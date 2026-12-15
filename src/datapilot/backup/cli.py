"""Stable public operations; evidence never contains raw exception messages."""

import argparse
import json
from pathlib import Path

from datapilot.backup import service
from datapilot.backup.files import BackupError


def parser():
    result = argparse.ArgumentParser(description="DataPilot 23 私有备份与隔离恢复")
    result.add_argument("--data-dir", type=Path, help="D盘项目数据根；默认读取Settings")
    operations = result.add_subparsers(dest="operation", required=True)
    backup = operations.add_parser("backup")
    backup.add_argument("--maintenance-proof", type=Path, required=True)
    prepare = operations.add_parser("prepare-restore")
    prepare.add_argument("--backup-id", required=True)
    prepare.add_argument("--port", type=int, choices=service.RESTORE_PORTS, default=55434)
    for name in ("restore", "verify", "adopt-constraints"):
        operation = operations.add_parser(name)
        operation.add_argument("--restore-id", required=True)
    offline = operations.add_parser("resume", help="仅离线校验，不重放数据库或恢复执行")
    offline.add_argument("--backup-id", required=True)
    return result


def main(argv=None):
    arguments = parser().parse_args(argv)
    try:
        if arguments.data_dir is None:
            from datapilot.config import Settings

            data = Settings().data_dir
        else:
            data = arguments.data_dir
        if arguments.operation == "backup":
            result = service.backup(data, arguments.maintenance_proof)
        elif arguments.operation == "prepare-restore":
            result = service.prepare_restore(data, arguments.backup_id, arguments.port)
        elif arguments.operation == "restore":
            result = service.restore(data, arguments.restore_id)
        elif arguments.operation == "verify":
            result = service.verify(data, arguments.restore_id)
        elif arguments.operation == "adopt-constraints":
            result = service.adopt_constraints(data, arguments.restore_id)
        else:
            result = service.resume(data, arguments.backup_id)
    except Exception as error:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "code": str(error)
                    if isinstance(error, BackupError)
                    else "backup_operation_failed",
                }
            )
        )
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0
