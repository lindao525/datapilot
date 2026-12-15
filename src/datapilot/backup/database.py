"""Read-only source snapshot and a six-role, parameterized restore contract."""

import hashlib
import re
from pathlib import Path
from types import SimpleNamespace

from psycopg import sql
from psycopg.rows import dict_row

from datapilot.backup.files import BackupError, digest, require

ROLES = tuple(
    "datapilot_" + name for name in ("admin", "owner", "ingest", "app", "reader", "rls_view")
)
ROLE_FLAGS = (
    "rolsuper",
    "rolinherit",
    "rolcreaterole",
    "rolcreatedb",
    "rolcanlogin",
    "rolreplication",
    "rolbypassrls",
)

CONSTRAINT_NORMALIZATION = "postgres-constant-varchar-array-to-text-v1"
CONSTRAINT_QUERY = (
    "SELECT n.nspname,c.relname,k.conname,pg_get_constraintdef(k.oid) AS definition "
    "FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid "
    "JOIN pg_namespace n ON n.oid=c.relnamespace "
    "WHERE n.nspname NOT LIKE 'pg_%' ORDER BY n.nspname,c.relname,k.conname"
)
# Only unbounded varchar SQL string constants are accepted. NULL, functions,
# other element/target types, typmods and nonconstant expressions stay untouched.
_VARCHAR_CONSTANT = r"'(?:''|[^'])*'::character varying"
_ARRAY_TEXT_CAST = re.compile(
    r"\(ARRAY\[(?P<elements>"
    + _VARCHAR_CONSTANT
    + r"(?:, "
    + _VARCHAR_CONSTANT
    + r")*)\]\)::text\[\]"
)


def normalize_constraint_definition(definition):
    """Distribute one safe array cast, retaining every operator/value/condition.

    PostgreSQL deparses the original varchar constant array cast as a whole;
    pg_restore reparses it with text casts on each element. Both convert the
    same unbounded character-varying literals to text in the same order.
    """

    def distribute(match):
        constants = re.findall(_VARCHAR_CONSTANT, match["elements"])
        return "ARRAY[" + ", ".join("(" + value + ")::text" for value in constants) + "]"

    return _ARRAY_TEXT_CAST.sub(distribute, definition)


def constraint_rows(connection, *, normalized=False):
    rows = query(connection, CONSTRAINT_QUERY)
    if not normalized:
        return rows
    metadata = query(
        connection,
        """
        SELECT n.nspname,c.relname,k.conname,
               to_jsonb(k) - ARRAY['oid','connamespace','conrelid','contypid','conindid',
                 'conparentid','confrelid','conpfeqop','conppeqop','conffeqop','conexclop',
                 'conbin','conkey','confkey','confdelsetcols'] AS state,
               k.connamespace::regnamespace::text AS constraint_namespace,
               CASE WHEN k.contypid=0 THEN NULL ELSE format_type(k.contypid,NULL) END AS type_name,
               CASE WHEN k.conindid=0 THEN NULL
                    ELSE pg_get_indexdef(k.conindid) END AS index_definition,
               (SELECT jsonb_build_array(pn.nspname,pc.relname,p.conname)
                  FROM pg_constraint p JOIN pg_class pc ON pc.oid=p.conrelid
                  JOIN pg_namespace pn ON pn.oid=pc.relnamespace
                  WHERE p.oid=k.conparentid) AS parent_constraint,
               (SELECT jsonb_build_array(rn.nspname,rc.relname) FROM pg_class rc
                  JOIN pg_namespace rn ON rn.oid=rc.relnamespace
                  WHERE rc.oid=k.confrelid) AS referenced_table,
               ARRAY(SELECT a.attname FROM pg_attribute a WHERE a.attrelid=k.conrelid
                  AND a.attnum=ANY(k.conkey) ORDER BY array_position(k.conkey,a.attnum)) AS columns,
               ARRAY(SELECT a.attname FROM pg_attribute a WHERE a.attrelid=k.confrelid
                  AND a.attnum=ANY(k.confkey)
                  ORDER BY array_position(k.confkey,a.attnum)) AS foreign_columns,
               ARRAY(SELECT a.attname FROM pg_attribute a WHERE a.attrelid=k.confrelid
                  AND a.attnum=ANY(k.confdelsetcols)
                  ORDER BY array_position(k.confdelsetcols,a.attnum)) AS delete_set_columns,
               ARRAY(SELECT u::regoperator::text FROM unnest(k.conpfeqop) u) AS parent_foreign_ops,
               ARRAY(SELECT u::regoperator::text FROM unnest(k.conppeqop) u) AS parent_parent_ops,
               ARRAY(SELECT u::regoperator::text FROM unnest(k.conffeqop) u) AS foreign_foreign_ops,
               ARRAY(SELECT u::regoperator::text FROM unnest(k.conexclop) u) AS exclusion_ops,
               (SELECT jsonb_agg(jsonb_build_object('name',a.attname,
                   'type',format_type(a.atttypid,a.atttypmod),'not_null',a.attnotnull,
                   'identity',a.attidentity,'generated',a.attgenerated,
                   'collation',(SELECT jsonb_build_array(cn.nspname,co.collname)
                     FROM pg_collation co JOIN pg_namespace cn ON cn.oid=co.collnamespace
                     WHERE co.oid=a.attcollation)) ORDER BY a.attnum)
                  FROM pg_attribute a WHERE a.attrelid=k.conrelid AND a.attnum>0
                    AND NOT a.attisdropped) AS table_columns
        FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid
        JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname NOT LIKE 'pg_%' ORDER BY n.nspname,c.relname,k.conname
    """,
    )
    require(len(rows) == len(metadata), "constraint_metadata_changed")
    result = []
    for row, attributes in zip(rows, metadata, strict=True):
        require(
            type(attributes.get("state", {}).get("conenforced")) is bool,
            "postgres18_constraint_enforcement_metadata_required",
        )
        require(
            all(row[key] == attributes[key] for key in ("nspname", "relname", "conname")),
            "constraint_metadata_changed",
        )
        result.append(
            {**attributes, "definition": normalize_constraint_definition(row["definition"])}
        )
    return result


def constraint_semantics(connection):
    """Self-contained frozen evidence for a backup whose source may later fail."""
    original = constraint_rows(connection)
    normalized = constraint_rows(connection, normalized=True)
    structural = [
        {key: value for key, value in row.items() if key != "definition"} for row in normalized
    ]
    return {
        "version": 1,
        "algorithm": CONSTRAINT_NORMALIZATION,
        "source_original": {"rows": len(original), "sha256": digest(original)},
        "normalized_constraints": {"rows": len(normalized), "sha256": digest(normalized)},
        "structural_metadata": {"rows": len(structural), "sha256": digest(structural)},
        "producer_source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    }


def verify_constraint_semantics(connection, expected, original_fingerprint):
    require(
        expected.get("version") == 1
        and expected.get("algorithm") == CONSTRAINT_NORMALIZATION
        and expected.get("source_original") == original_fingerprint,
        "constraint_semantics_unbound",
    )
    actual = constraint_semantics(connection)
    require(
        actual["normalized_constraints"] == expected["normalized_constraints"]
        and actual["structural_metadata"] == expected["structural_metadata"],
        "restored_normalized_constraints_mismatch",
    )
    return expected["algorithm"]


def query(connection, statement, parameters=None):
    with connection.cursor(row_factory=dict_row) as cursor:
        cursor.execute(statement, parameters)
        return cursor.fetchall()


def capture_roles(connection):
    # pg_authid includes SCRAM verifiers. This object is NEVER printed or placed
    # in public evidence; only roles.json in the restricted backup tree stores it.
    roles = query(
        connection,
        """
        SELECT rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,
               rolreplication,rolbypassrls,rolconnlimit,rolvaliduntil::text,rolpassword
        FROM pg_authid WHERE rolname=ANY(%s) ORDER BY rolname
    """,
        (list(ROLES),),
    )
    require({row["rolname"] for row in roles} == set(ROLES), "six_project_roles_required")
    # PostgreSQL's NULL (default) and explicit infinity both mean no expiry;
    # ALTER ROLE has no NULL form. Normalize that semantic equivalence.
    for role in roles:
        role["rolvaliduntil"] = role["rolvaliduntil"] or "infinity"
    memberships = query(
        connection,
        """
        SELECT r.rolname AS role,m.rolname AS member,g.rolname AS grantor,
               a.admin_option,a.inherit_option,a.set_option
        FROM pg_auth_members a JOIN pg_roles r ON r.oid=a.roleid
        JOIN pg_roles m ON m.oid=a.member JOIN pg_roles g ON g.oid=a.grantor
        WHERE r.rolname=ANY(%s) OR m.rolname=ANY(%s)
        ORDER BY r.rolname,m.rolname,g.rolname
    """,
        (list(ROLES), list(ROLES)),
    )
    require(
        all(row[key] in ROLES for row in memberships for key in ("role", "member", "grantor")),
        "external_role_membership_forbidden",
    )
    settings = query(
        connection,
        """
        SELECT r.rolname,CASE WHEN s.setdatabase=0 THEN NULL ELSE d.datname END AS database,
               s.setconfig
        FROM pg_db_role_setting s JOIN pg_roles r ON r.oid=s.setrole
        LEFT JOIN pg_database d ON d.oid=s.setdatabase
        WHERE r.rolname=ANY(%s) ORDER BY r.rolname,d.datname NULLS FIRST
    """,
        (list(ROLES),),
    )
    require(
        all(row["database"] in (None, "datapilot") for row in settings),
        "unexpected_role_database_setting",
    )
    return {"version": 1, "roles": roles, "memberships": memberships, "settings": settings}


def validate_roles(record):
    require(
        type(record) is dict
        and set(record) == {"version", "roles", "memberships", "settings"}
        and record["version"] == 1,
        "role_bundle_invalid",
    )
    expected = {"rolname", *ROLE_FLAGS, "rolconnlimit", "rolvaliduntil", "rolpassword"}
    require(
        len(record["roles"]) == len(ROLES)
        and {row.get("rolname") for row in record["roles"]} == set(ROLES),
        "six_project_roles_required",
    )
    for row in record["roles"]:
        require(
            set(row) == expected
            and all(type(row[key]) is bool for key in ROLE_FLAGS)
            and type(row["rolconnlimit"]) is int,
            "role_attributes_invalid",
        )
        require(
            row["rolpassword"] is None or isinstance(row["rolpassword"], str),
            "role_password_invalid",
        )
    for row in record["memberships"]:
        require(
            set(row)
            == {"role", "member", "grantor", "admin_option", "inherit_option", "set_option"}
            and all(row[key] in ROLES for key in ("role", "member", "grantor"))
            and all(
                type(row[key]) is bool for key in ("admin_option", "inherit_option", "set_option")
            ),
            "role_membership_invalid",
        )
    for row in record["settings"]:
        require(
            set(row) == {"rolname", "database", "setconfig"}
            and row["rolname"] in ROLES
            and row["database"] in (None, "datapilot")
            and isinstance(row["setconfig"], list)
            and all(isinstance(value, str) and "=" in value for value in row["setconfig"]),
            "role_settings_invalid",
        )
    return record


def restore_roles(connection, record, *, database_settings=False):
    """Caller has already checked ownership, empty cluster and one-shot journal.

    No SQL text is accepted from the bundle. Identifiers and values are quoted
    by psycopg; the only possible role targets are the six fixed names.
    """
    validate_roles(record)
    with connection.cursor() as cursor:
        if not database_settings:
            for row in record["roles"]:
                name = sql.Identifier(row["rolname"])
                if row["rolname"] != "datapilot_admin":
                    cursor.execute(sql.SQL("CREATE ROLE {} NOLOGIN").format(name))
                flags = []
                for attribute, keyword in zip(
                    ROLE_FLAGS,
                    (
                        "SUPERUSER",
                        "INHERIT",
                        "CREATEROLE",
                        "CREATEDB",
                        "LOGIN",
                        "REPLICATION",
                        "BYPASSRLS",
                    ),
                    strict=True,
                ):
                    flags.append(sql.SQL(keyword if row[attribute] else "NO" + keyword))
                cursor.execute(
                    sql.SQL("ALTER ROLE {} WITH {} CONNECTION LIMIT {} PASSWORD {}").format(
                        name,
                        sql.SQL(" ").join(flags),
                        sql.Literal(row["rolconnlimit"]),
                        sql.Literal(row["rolpassword"]),
                    )
                )
                cursor.execute(
                    sql.SQL("ALTER ROLE {} VALID UNTIL {}").format(
                        name, sql.Literal(row["rolvaliduntil"] or "infinity")
                    )
                )
            for row in record["memberships"]:
                cursor.execute(
                    sql.SQL(
                        "GRANT {} TO {} WITH ADMIN {}, INHERIT {}, SET {} GRANTED BY {}"
                    ).format(
                        sql.Identifier(row["role"]),
                        sql.Identifier(row["member"]),
                        sql.Literal(row["admin_option"]),
                        sql.Literal(row["inherit_option"]),
                        sql.Literal(row["set_option"]),
                        sql.Identifier(row["grantor"]),
                    )
                )
        for row in record["settings"]:
            if (row["database"] is not None) != database_settings:
                continue
            database = sql.SQL(" IN DATABASE datapilot") if database_settings else sql.SQL("")
            for config in row["setconfig"]:
                name, value = config.split("=", 1)
                # A variable is an identifier, never an executable SQL fragment.
                cursor.execute(
                    sql.SQL("ALTER ROLE {}{} SET {} TO {}").format(
                        sql.Identifier(row["rolname"]),
                        database,
                        sql.Identifier(name),
                        sql.Literal(value),
                    )
                )


def maintenance_state(connection):
    statements = {
        "model_reserved_or_uncertain": (
            "SELECT count(*) AS n FROM platform.model_calls WHERE state IN ('reserved','uncertain')"
        ),
        "jobs_running": "SELECT count(*) AS n FROM platform.analysis_jobs WHERE status='running'",
        "operations_dispatching_or_uncertain": (
            "SELECT count(*) AS n FROM platform.analysis_operations "
            "WHERE status IN ('dispatching','uncertain')"
        ),
        "reports_building": (
            "SELECT count(*) AS n FROM platform.report_artifacts WHERE status='building'"
        ),
        "dispatches_processing": (
            "SELECT count(*) AS n FROM platform.task_dispatches WHERE status='processing'"
        ),
        "other_active_transactions": (
            "SELECT count(*) AS n FROM pg_stat_activity WHERE datname=current_database() "
            "AND pid<>pg_backend_pid() AND backend_type='client backend' "
            "AND (state<>'idle' OR xact_start IS NOT NULL)"
        ),
        "prepared_transactions": (
            "SELECT count(*) AS n FROM pg_prepared_xacts WHERE database=current_database()"
        ),
    }
    values = {key: query(connection, statement)[0]["n"] for key, statement in statements.items()}
    require(all(value == 0 for value in values.values()), "maintenance_database_not_quiescent")
    return values


def database_fingerprint(connection):
    """Hashes contain all user rows and normalized security definitions, no OIDs.

    A fresh snapshot on another cluster yields the same digest, whereas changing
    ownership, RLS, ACLs, function bodies or historical financial rows changes it.
    Raw rows stay in memory only. Sorting hashes is bounded by source row count.
    """
    tables = query(
        connection,
        """
        SELECT n.nspname,c.relname,c.relkind FROM pg_class c
        JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema'
        AND c.relkind IN ('r','p','m') ORDER BY n.nspname,c.relname
    """,
    )
    result = {"tables": {}, "catalog": {}}
    for table in tables:
        statement = sql.SQL("SELECT to_jsonb(t) AS row FROM {}.{} t").format(
            sql.Identifier(table["nspname"]), sql.Identifier(table["relname"])
        )
        hashes = sorted(digest(row["row"]) for row in query(connection, statement))
        result["tables"][table["nspname"] + "." + table["relname"]] = {
            "rows": len(hashes),
            "sha256": digest(hashes),
        }
    catalogs = {
        "database": "SELECT datname,pg_get_userbyid(datdba) AS owner,datacl::text,"
        "pg_encoding_to_char(encoding) AS encoding,datcollate,datctype "
        "FROM pg_database WHERE datname=current_database()",
        "schemas": "SELECT nspname,pg_get_userbyid(nspowner) AS owner,nspacl::text "
        "FROM pg_namespace WHERE nspname NOT LIKE 'pg_%' "
        "AND nspname<>'information_schema' ORDER BY nspname",
        "relations": "SELECT n.nspname,c.relname,c.relkind,pg_get_userbyid(c.relowner) AS owner,"
        "c.relacl::text,c.relrowsecurity,c.relforcerowsecurity,"
        "CASE WHEN c.relkind IN ('v','m') THEN pg_get_viewdef(c.oid) END AS definition "
        "FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
        "WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema' "
        "ORDER BY n.nspname,c.relname",
        "columns": "SELECT n.nspname,c.relname,a.attname,a.attacl::text "
        "FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid "
        "JOIN pg_namespace n ON n.oid=c.relnamespace "
        "WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema' "
        "AND a.attnum>0 AND NOT a.attisdropped ORDER BY n.nspname,c.relname,a.attnum",
        "policies": "SELECT n.nspname,c.relname,p.polname,p.polcmd,p.polpermissive,"
        "ARRAY(SELECT CASE WHEN u=0 THEN 'PUBLIC' ELSE pg_get_userbyid(u) END "
        "FROM unnest(p.polroles) u ORDER BY 1) AS roles,"
        "pg_get_expr(p.polqual,p.polrelid) AS using_expr,"
        "pg_get_expr(p.polwithcheck,p.polrelid) AS check_expr "
        "FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid "
        "JOIN pg_namespace n ON n.oid=c.relnamespace "
        "ORDER BY n.nspname,c.relname,p.polname",
        "functions": "SELECT n.nspname,p.proname,pg_get_function_identity_arguments(p.oid) AS args,"
        "pg_get_userbyid(p.proowner) AS owner,p.proacl::text,p.proconfig,"
        "pg_get_functiondef(p.oid) AS definition "
        "FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
        "WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema' "
        "AND p.prokind<>'a' ORDER BY n.nspname,p.proname,args",
        "triggers": "SELECT n.nspname,c.relname,t.tgname,t.tgenabled,"
        "pg_get_triggerdef(t.oid) AS definition FROM pg_trigger t "
        "JOIN pg_class c ON c.oid=t.tgrelid "
        "JOIN pg_namespace n ON n.oid=c.relnamespace "
        "WHERE NOT t.tgisinternal AND n.nspname NOT LIKE 'pg_%' "
        "ORDER BY n.nspname,c.relname,t.tgname",
        "constraints": "SELECT n.nspname,c.relname,k.conname,"
        "pg_get_constraintdef(k.oid) AS definition "
        "FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid "
        "JOIN pg_namespace n ON n.oid=c.relnamespace "
        "WHERE n.nspname NOT LIKE 'pg_%' ORDER BY n.nspname,c.relname,k.conname",
        "default_acl": "SELECT pg_get_userbyid(d.defaclrole) AS role,n.nspname,d.defaclobjtype,"
        "d.defaclacl::text FROM pg_default_acl d "
        "LEFT JOIN pg_namespace n ON n.oid=d.defaclnamespace "
        "ORDER BY role,n.nspname,d.defaclobjtype",
    }
    for name, statement in catalogs.items():
        rows = query(connection, statement)
        result["catalog"][name] = {"rows": len(rows), "sha256": digest(rows)}
    sequences = query(
        connection,
        """
        SELECT schemaname,sequencename FROM pg_sequences
        WHERE schemaname NOT LIKE 'pg_%' ORDER BY schemaname,sequencename
    """,
    )
    states = []
    for row in sequences:
        state = query(
            connection,
            sql.SQL("SELECT last_value,is_called FROM {}.{}").format(
                sql.Identifier(row["schemaname"]), sql.Identifier(row["sequencename"])
            ),
        )[0]
        states.append({**row, **state})
    result["catalog"]["sequences"] = {"rows": len(states), "sha256": digest(states)}
    return result


def verify_recovery_payloads(connection, data_root):
    """Authenticate every persisted recovery ciphertext using its frozen binding.

    No store transaction, lease acquisition, graph execution or model adapter
    dispatch is called. Decrypted values exist only in local memory, and the
    returned evidence hashes ciphertext and binding metadata, never plaintext.
    Completed/failed jobs and orphan pending writes are included, not only the
    latest checkpoint or currently resumable tasks.
    """
    from datapilot.recovery.crypto import Vault
    from datapilot.recovery.model import RecoveryModelReceipt
    from datapilot.recovery.runtime import DurableRuntime
    from datapilot.recovery.saver import FencedPostgresSaver

    counts = dict.fromkeys(
        ("job_inputs", "checkpoints", "pending_writes", "operations", "receipts"), 0
    )
    proofs = []
    try:
        vault = Vault(data_root)
        jobs = query(connection, "SELECT * FROM platform.analysis_jobs ORDER BY query_id")
        indexed = {str(row["query_id"]): row for row in jobs}

        def token_for(row):
            require(str(row["query_id"]) in indexed, "recovery_payload_orphan")
            job = indexed[str(row["query_id"])]
            return SimpleNamespace(
                **{
                    key: job[key]
                    for key in (
                        "query_id",
                        "principal_id",
                        "org_id",
                        "scope_sha256",
                        "binding_sha256",
                        "data_version",
                    )
                }
            )

        def authenticate(kind, encrypted, binding):
            value = vault.open(encrypted, binding=binding)
            counts[kind] += 1
            proofs.append(
                {
                    "kind": kind,
                    "binding_sha256": digest(binding),
                    "ciphertext_sha256": hashlib.sha256(encrypted.encode()).hexdigest(),
                }
            )
            return value

        for job in jobs:
            # analysis_input_v1 was originally sealed by service.input_binding.
            # The DB stores only the scope digest, not the original Scope JSON;
            # use those frozen digests rather than today's identity or catalog.
            binding = {
                "purpose": "analysis_input_v1",
                "idem_sha256": job["idem_sha256"],
                "request_sha256": job["request_sha256"],
                "scope_sha256": job["scope_sha256"],
                "binding_sha256": job["binding_sha256"],
                "key_id": vault.key_id,
            }
            authenticate("job_inputs", job["encrypted_body"], binding)
        checkpoints = query(
            connection,
            "SELECT * FROM platform.analysis_checkpoints "
            "ORDER BY query_id,checkpoint_ns,checkpoint_id",
        )
        for row in checkpoints:
            saver = FencedPostgresSaver(None, token_for(row), vault)
            value = authenticate(
                "checkpoints",
                row["checkpoint_bundle"],
                saver._binding(row["checkpoint_ns"], row["checkpoint_id"], "checkpoint"),
            )
            require(
                type(value) is dict
                and set(value) == {"checkpoint", "metadata", "new_versions", "parent_checkpoint_id"}
                and type(value["checkpoint"]) is dict
                and value["checkpoint"].get("id") == row["checkpoint_id"]
                and type(value["metadata"]) is dict
                and type(value["new_versions"]) is dict
                and value["parent_checkpoint_id"] == row["parent_checkpoint_id"],
                "recovery_checkpoint_payload_invalid",
            )
        pending = query(
            connection,
            "SELECT * FROM platform.analysis_pending_writes "
            "ORDER BY query_id,checkpoint_ns,checkpoint_id,task_id,write_index",
        )
        for row in pending:
            saver = FencedPostgresSaver(None, token_for(row), vault)
            value = authenticate(
                "pending_writes",
                row["writes_bundle"],
                saver._binding(
                    row["checkpoint_ns"],
                    row["checkpoint_id"],
                    "pending_write",
                    task_id=row["task_id"],
                    write_index=row["write_index"],
                ),
            )
            require(
                type(value) is dict and set(value) == {"channel", "value", "task_path"},
                "recovery_pending_payload_invalid",
            )
            saver._string(value["channel"], 200)
            saver._string(value["task_path"], 2000, empty=True)
        operations = query(
            connection, "SELECT * FROM platform.analysis_operations ORDER BY query_id,op_key"
        )
        indexed_operations = {(str(row["query_id"]), row["op_key"]): row for row in operations}
        for row in operations:
            if row["encrypted_result"] is None:
                continue
            token = token_for(row)
            if row["kind"] == "model" and row["model_call_id"] is not None:
                binding = RecoveryModelReceipt(
                    None, token, vault, row["op_key"], row["input_sha256"]
                ).binding()
            else:
                runtime = SimpleNamespace(identifier=str(row["query_id"]), token=token, vault=vault)
                binding = DurableRuntime.operation_binding(runtime, row)
            authenticate("operations", row["encrypted_result"], binding)
        receipts = query(
            connection, "SELECT * FROM platform.analysis_model_receipts ORDER BY model_call_id"
        )
        for row in receipts:
            operation = indexed_operations.get((str(row["query_id"]), row["op_key"]))
            require(
                operation is not None
                and operation["kind"] == "model"
                and operation["model_call_id"] == row["model_call_id"],
                "recovery_receipt_binding_invalid",
            )
            binding = RecoveryModelReceipt(
                None, token_for(row), vault, row["op_key"], operation["input_sha256"]
            ).binding()
            authenticate("receipts", row["encrypted_result"], binding)
        return {
            "version": 1,
            "counts": counts,
            "authenticated": sum(counts.values()),
            "ciphertext_binding_sha256": digest(proofs),
            "plaintext_saved": False,
            "worker_started": False,
            "model_calls_sent": 0,
        }
    except Exception:
        # Never forward Fernet payloads, private paths, model messages or a DB
        # exception whose query parameters could contain encrypted material.
        raise BackupError("recovery_payload_authentication_failed") from None
