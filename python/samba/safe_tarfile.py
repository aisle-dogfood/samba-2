# Unix SMB/CIFS implementation.
# Copyright (C) Douglas Bagnall <douglas.bagnall@catalyst.net.nz>
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.


import os
import tarfile
from pathlib import Path
from tarfile import ExtractError, TarFile as UnsafeTarFile


class TarFile(UnsafeTarFile):
    """This TarFile implementation is trying to ameliorate CVE-2007-4559,
    where tarfile.TarFiles can step outside of the target directory
    using '../../'.
    """

    try:
        # New in version 3.11.4 (also has been backported)
        # https://docs.python.org/3/library/tarfile.html#tarfile.TarFile.extraction_filter
        # https://peps.python.org/pep-0706/
        extraction_filter = staticmethod(tarfile.tar_filter)
    except AttributeError:
        def extract(self, member, path="", set_attrs=True, *,
                    numeric_owner=False):
            self._safetarfile_check(path if path else ".")
            super().extract(member, path, set_attrs=set_attrs,
                            numeric_owner=numeric_owner)

        def extractall(self, path=".", members=None, *, numeric_owner=False):
            self._safetarfile_check(path)
            super().extractall(path, members,
                               numeric_owner=numeric_owner)

        def _safetarfile_check(self, extraction_path):
            # Normalize and resolve the extraction path
            extraction_path = self._resolve_path(extraction_path)
            
            for tarinfo in self.__iter__():
                if self._is_traversal_attempt(tarinfo=tarinfo,
                                             extraction_path=extraction_path):
                    raise ExtractError(
                        "Attempted directory traversal for "
                        f"member: {tarinfo.name}")
                if self._is_unsafe_symlink(tarinfo=tarinfo,
                                          extraction_path=extraction_path):
                    raise ExtractError(
                        "Attempted directory traversal via symlink for "
                        f"member: {tarinfo.linkname}")
                if self._is_unsafe_link(tarinfo=tarinfo,
                                       extraction_path=extraction_path):
                    raise ExtractError(
                        "Attempted directory traversal via link for "
                        f"member: {tarinfo.linkname}")

        def _resolve_path(self, path):
            return os.path.realpath(os.path.abspath(path))

        def _is_path_in_dir(self, path, basedir):
            # Ensure basedir is normalized
            basedir = self._resolve_path(basedir)
            resolved_path = self._resolve_path(os.path.join(basedir, path))
            return (resolved_path.startswith(basedir + os.sep) or 
                    resolved_path == basedir)

        def _is_traversal_attempt(self, tarinfo, extraction_path):
            # Check for obvious path traversal patterns
            if (tarinfo.name.startswith(os.sep)
               or ".." + os.sep in tarinfo.name):
                return True
            
            # Validate that the resolved extraction path stays within bounds
            member_path = os.path.join(extraction_path, tarinfo.name)
            resolved_member_path = self._resolve_path(member_path)
            if not resolved_member_path.startswith(extraction_path + os.sep):
                # Also allow exact match for the extraction_path itself
                if resolved_member_path != extraction_path:
                    return True
            
            return False

        def _is_unsafe_symlink(self, tarinfo, extraction_path):
            if tarinfo.issym():
                symlink_file = Path(
                    os.path.normpath(os.path.join(extraction_path,
                                     tarinfo.linkname)))
                if not self._is_path_in_dir(symlink_file, extraction_path):
                    return True
            return False

        def _is_unsafe_link(self, tarinfo, extraction_path):
            if tarinfo.islnk():
                link_file = Path(
                    os.path.normpath(os.path.join(extraction_path,
                                                  tarinfo.linkname)))
                if not self._is_path_in_dir(link_file, extraction_path):
                    return True
            return False


open = TarFile.open
