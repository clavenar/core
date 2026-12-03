"""Publish measured release directories and archives."""

import os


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
