"""Pack and publish measured release directories."""

from gzip import GzipFile
import os
import re
from shutil import copyfileobj
import stat
import tarfile


def package_archive(directory, archive, files):
    with archive.open("xb") as output:
        with GzipFile(fileobj=output, filename="", mode="wb", mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as tar:
                for name, path in sorted(files.items()):
                    entry = tarfile.TarInfo(f"{directory.name}/{name}")
                    with path.open("rb") as source:
                        info = os.fstat(source.fileno())
                        entry.size = info.st_size
                        entry.mode = stat.S_IMODE(info.st_mode)
                        tar.addfile(entry, source)


def publish_bundle(directory, destination, archive=None):
    archive_path = None
    if archive is not None:
        archive_path = destination.with_name(destination.name + ".tar.gz")
        os.link(archive, archive_path)
    try:
        directory.rename(destination)
    except OSError:
        if archive_path is not None:
            archive_path.unlink()
        raise


class BoundedArchiveStream:
    def __init__(self, source, maximum):
        self.source = source
        self.remaining = maximum

    def read(self, size=-1):
        limit = self.remaining + 1
        data = self.source.read(limit if size < 0 else min(size, limit))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ValueError("the expanded release archive exceeds its size limit")
        return data


def unpack_release_archive(archive, directory, *, maximum_file_bytes, flat):
    maximum_archive_bytes = 128 * 1024 * 1024
    bundle_directory = None
    try:
        with os.fdopen(os.open(archive, os.O_RDONLY | os.O_NONBLOCK), "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > maximum_archive_bytes:
                raise ValueError("expected a bounded regular release archive")
            with GzipFile(fileobj=source, mode="rb") as expanded:
                stream = BoundedArchiveStream(expanded, maximum_archive_bytes)
                with tarfile.open(fileobj=stream, mode="r|") as tar:
                    for index, member in enumerate(tar, 1):
                        parts = member.name.split("/")
                        if (index > 64 or len(member.name) > 256 or len(parts) < 2
                                or (flat and len(parts) != 2)
                                or any(part in (".", "..") or re.fullmatch(r"[A-Za-z0-9._-]+", part) is None
                                       for part in parts)):
                            raise ValueError("invalid release archive entry name")
                        if (member.type != tarfile.REGTYPE or member.sparse is not None
                                or not 0 <= member.size <= maximum_file_bytes):
                            raise ValueError("expected bounded regular release files")
                        bundle = directory / parts[0]
                        if bundle_directory is None:
                            bundle.mkdir()
                            bundle_directory = bundle
                        elif bundle_directory != bundle:
                            raise ValueError("the release archive contains multiple bundles")
                        target = bundle.joinpath(*parts[1:])
                        target.parent.mkdir(parents=True, exist_ok=True)
                        entry = tar.extractfile(member)
                        if entry is None:
                            raise ValueError("the release archive entry has no data")
                        with entry, target.open("xb") as output:
                            copyfileobj(entry, output)
                        target.chmod(0o600 | (member.mode & stat.S_IXUSR))
    except (EOFError, tarfile.TarError) as error:
        raise ValueError("could not read the release archive") from error
    if bundle_directory is None:
        raise ValueError("the release archive is empty")
    return bundle_directory
