#!/usr/bin/env python3
"""Create, inspect, verify and install local Hju EGL application packages."""
import argparse
import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path, PurePosixPath

MAGIC = "hju-egl-package"
VERSION = 1
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def package_manifest(path: Path) -> tuple[dict, dict[str, Path]]:
    files = {}
    for item in sorted(path.rglob("*")):
        if item.is_symlink():
            raise ValueError(f"symlinks are not allowed: {item}")
        if item.is_file():
            relative = item.relative_to(path).as_posix()
            if relative == "manifest.json":
                raise ValueError("source reserves manifest.json")
            files[relative] = item
    return {"format": MAGIC, "format_version": VERSION, "files": {
        name: hashlib.sha256(item.read_bytes()).hexdigest() for name, item in files.items()
    }}, files


def read_package(path: Path):
    archive = zipfile.ZipFile(path, "r")
    try:
        manifest = json.loads(archive.read("manifest.json"))
        if manifest.get("format") != MAGIC or manifest.get("format_version") != VERSION:
            raise ValueError("unsupported EGL package format")
        entries = manifest.get("files")
        if not isinstance(entries, dict):
            raise ValueError("invalid file manifest")
        members = set(archive.namelist())
        if members != set(entries) | {"manifest.json"}:
            raise ValueError("archive contents do not match manifest")
        for name, digest in entries.items():
            safe = PurePosixPath(name)
            if safe.is_absolute() or ".." in safe.parts or "\\" in name or not name:
                raise ValueError(f"unsafe package path: {name}")
            actual = hashlib.sha256(archive.read(name)).hexdigest()
            if actual != digest:
                raise ValueError(f"integrity check failed: {name}")
        return archive, manifest
    except Exception:
        archive.close()
        raise


def main():
    parser = argparse.ArgumentParser(prog="egl", description="Gestor de paquetes Hjú (.egl)")
    commands = parser.add_subparsers(dest="command", required=True)
    pack = commands.add_parser("pack", help="crear paquete desde un directorio")
    pack.add_argument("source", type=Path)
    pack.add_argument("output", type=Path)
    pack.add_argument("--name", required=True, help="identificador del paquete")
    pack.add_argument("--version", required=True, help="versión del paquete")
    verify = commands.add_parser("verify", help="validar estructura e integridad")
    verify.add_argument("package", type=Path)
    info = commands.add_parser("info", help="mostrar contenido del paquete")
    info.add_argument("package", type=Path)
    install = commands.add_parser("install", help="instalar en un directorio local")
    install.add_argument("package", type=Path)
    install.add_argument("--root", type=Path, default=Path("hju-root"))
    args = parser.parse_args()
    try:
        if args.command == "pack":
            if not args.source.is_dir():
                raise ValueError("source must be a directory")
            if not NAME_RE.fullmatch(args.name) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?", args.version):
                raise ValueError("use un nombre simple y una versión semántica, por ejemplo 1.2.3")
            manifest, files = package_manifest(args.source)
            manifest.update({"name": args.name, "package_version": args.version, "architecture": "x86_64"})
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(args.output, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("manifest.json", json.dumps(manifest, sort_keys=True, indent=2) + "\n")
                for name, item in files.items():
                    z.write(item, name)
            print(f"EGL creado: {args.output} ({len(files)} archivos)")
        else:
            archive, manifest = read_package(args.package)
            try:
                if args.command == "verify":
                    print(f"Correcto: {len(manifest['files'])} archivos verificados")
                elif args.command == "info":
                    print(f"{manifest['name']} {manifest['package_version']} (x86_64)\nArchivos: {len(manifest['files'])}")
                    for name in manifest["files"]:
                        print(name)
                else:
                    destination = (args.root / manifest["name"] / manifest["package_version"]).resolve()
                    root = args.root.resolve()
                    destination.relative_to(root)
                    for name in manifest["files"]:
                        target = (destination / name).resolve()
                        target.relative_to(destination)
                    for name in manifest["files"]:
                        target = destination / name
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(archive.read(name))
                    print(f"Instalado en {destination}")
            finally:
                archive.close()
    except (OSError, ValueError, KeyError, zipfile.BadZipFile, json.JSONDecodeError) as error:
        print(f"egl: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
