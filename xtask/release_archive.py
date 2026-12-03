"""Pack and publish measured release directories."""

from gzip import GzipFile
import os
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
