"""Loopback operator commands; generated passwords only enter a private D-drive file."""

import argparse
import json
import os
import secrets
import subprocess
import sys
from uuid import uuid4

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import insert as pg_insert

from datapilot.config import Settings
from datapilot.identity.passwords import hash_password
from datapilot.identity.store import IdentityStore, _username
from datapilot.persistence.local import engine_for, local_url
from datapilot.persistence.schema_identity import memberships, organizations, users
from datapilot.recovery.crypto import _private_path, _read_private, _root
from datapilot.semantic.catalog import digest, load_catalog, validate_scope
from datapilot.semantic.models import AccessFile, TrustedScope


def _private_acl(path):
    if os.name != "nt":
        path.chmod(0o700 if path.is_dir() else 0o600)
        return
    # Construct a new protected ACL with exactly the operator SID. Directory ACEs
    # inherit to new files, so plaintext is private from the instant of creation.
    # Persist the DACL through .NET without cmdlet module loading or changing
    # ownership (which could require the operator to hold SeRestorePrivilege).
    script = """
      $ErrorActionPreference='Stop'
      $p=$env:DATAPILOT_PRIVATE_ACL_PATH
      $sid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User
      $isDir=[System.IO.Directory]::Exists($p)
      if($isDir){$acl=New-Object System.Security.AccessControl.DirectorySecurity}
      else{$acl=New-Object System.Security.AccessControl.FileSecurity}
      $acl.SetAccessRuleProtection($true,$false)
      $inherit=[System.Security.AccessControl.InheritanceFlags]::None
      if($isDir){$inherit=[System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'}
      $rule=New-Object System.Security.AccessControl.FileSystemAccessRule(
        $sid,[System.Security.AccessControl.FileSystemRights]::FullControl,$inherit,
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow)
      $acl.AddAccessRule($rule)
      if($isDir){[System.IO.Directory]::SetAccessControl($p,$acl)}
      else{[System.IO.File]::SetAccessControl($p,$acl)}
      if($isDir){$actual=[System.IO.Directory]::GetAccessControl($p)}
      else{$actual=[System.IO.File]::GetAccessControl($p)}
      $rules=@($actual.GetAccessRules($true,$true,
        [System.Security.Principal.SecurityIdentifier]))
      $allow=[System.Security.AccessControl.AccessControlType]::Allow
      $full=[System.Security.AccessControl.FileSystemRights]::FullControl
      if(-not $actual.AreAccessRulesProtected -or $rules.Count -ne 1 -or
         $rules[0].IdentityReference -ne $sid -or
         $rules[0].AccessControlType -ne $allow -or $rules[0].FileSystemRights -ne $full){
        throw 'Private credential ACL verification failed'
      }
    """
    subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, "DATAPILOT_PRIVATE_ACL_PATH": str(path)},
        creationflags=subprocess.CREATE_NO_WINDOW,
    )


def _write_passwords(data_dir, records):
    root = _root(data_dir)
    directory = _private_path(root, "identity", create_directory=True)
    directory.mkdir(mode=0o700, exist_ok=True)
    _private_acl(directory)
    path = directory / f"temporary-passwords-{uuid4()}.json"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, 0o600), "w", encoding="utf-8") as target:
        json.dump({"temporary_passwords": records}, target, ensure_ascii=False, indent=2)
        target.flush()
        os.fsync(target.fileno())
    _private_acl(path)
    return path


def _access_scopes(settings):
    root = _root(settings.data_dir)
    path = _private_path(root, "semantic-access.json")
    if settings.semantic_access_file is not None and settings.semantic_access_file != path:
        raise ValueError("bootstrap requires the established local access file")
    records = AccessFile.model_validate_json(_read_private(path))
    scopes = [record.scope for record in records.principals]
    if len({(scope.principal_id, scope.org_id) for scope in scopes}) != len(scopes):
        raise ValueError("duplicate bootstrap principal")
    for scope in scopes:
        validate_scope(scope, load_catalog())
        _username(scope.principal_id)
    return scopes


def bootstrap(settings, store):
    scopes = _access_scopes(settings)
    with store.engine.connect() as connection:
        existing = set(connection.scalars(sa.select(users.c.username)))
    names = {_username(scope.principal_id) for scope in scopes}
    passwords = {name: secrets.token_urlsafe(24) for name in sorted(names - existing)}
    password_file = _write_passwords(settings.data_dir, passwords) if passwords else None
    encoded = {username: hash_password(password) for username, password in passwords.items()}
    # All database effects commit together. The private password file is durable
    # first, so a process interruption cannot leave users with lost credentials.
    with store.engine.begin() as connection:
        created = {}
        for username, password_hash in encoded.items():
            user_id = uuid4()
            connection.execute(
                sa.insert(users).values(
                    user_id=user_id, username=username, password_hash=password_hash
                )
            )
            created[username] = user_id
        for scope in scopes:
            connection.execute(
                pg_insert(organizations)
                .values(org_id=scope.org_id, name=scope.org_id)
                .on_conflict_do_nothing()
            )
            # Bootstrap never overwrites a later grant or reverses a revocation.
            if _username(scope.principal_id) in created:
                connection.execute(
                    sa.insert(memberships).values(
                        user_id=created[_username(scope.principal_id)],
                        org_id=scope.org_id,
                        principal_id=scope.principal_id,
                        role="analyst",
                        scope=scope.model_dump(mode="json"),
                        scope_sha256=digest(scope),
                    )
                )
    return {
        "status": "bootstrapped",
        "created_users": len(passwords),
        "password_file": str(password_file) if password_file else None,
        "secrets_printed": False,
    }


def main():
    parser = argparse.ArgumentParser(description="Local DataPilot identity administration")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("bootstrap")
    for name in ("create-user", "reset-password", "disable", "revoke"):
        command = commands.add_parser(name)
        command.add_argument("--username", required=True)
    grant = commands.add_parser("grant")
    grant.add_argument("--username", required=True)
    grant.add_argument("--scope-file", required=True)
    grant.add_argument("--role", choices=("viewer", "analyst", "org_admin"), required=True)
    remove = commands.add_parser("remove-member")
    remove.add_argument("--username", required=True)
    remove.add_argument("--org-id", required=True)
    org = commands.add_parser("create-org")
    org.add_argument("--org-id", required=True)
    org.add_argument("--name", required=True)
    args = parser.parse_args()
    engine = None
    try:
        settings = Settings()
        engine = engine_for(local_url(settings, "app"))
        store = IdentityStore(engine)
        result = {"status": "updated", "secrets_printed": False}
        if args.command == "bootstrap":
            result = bootstrap(settings, store)
        elif args.command in ("create-user", "reset-password"):
            password = secrets.token_urlsafe(24)
            username = _username(args.username)
            path = _write_passwords(settings.data_dir, {username: password})
            if args.command == "create-user":
                store.create_user(username, password)
            else:
                store.set_password(username, password)
            result["password_file"] = str(path)
        elif args.command == "grant":
            from pathlib import Path

            path = Path(args.scope_file)
            root = _root(settings.data_dir)
            if not path.is_absolute() or not path.resolve().is_relative_to(root):
                raise ValueError("scope file must be in the data directory")
            scope = TrustedScope.model_validate_json(_read_private(path, limit=65536))
            store.grant(args.username, scope, args.role)
        elif args.command == "create-org":
            store.create_organization(args.org_id, args.name)
        elif args.command == "disable":
            store.disable_user(args.username)
        elif args.command == "revoke":
            store.revoke_user_sessions(args.username)
        else:
            store.remove_membership(args.username, args.org_id)
    except Exception:
        print(
            "Identity operation failed; check local target, inputs and permissions", file=sys.stderr
        )
        raise SystemExit(2) from None
    finally:
        if engine is not None:
            engine.dispose()
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
