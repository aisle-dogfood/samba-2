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
            if not path:
                path = os.getcwd()
            self._safetarfile_check(path)
            super().extract(member, path, set_attrs=set_attrs,
                            numeric_owner=numeric_owner)

        def extractall(self, path=".", members=None, *, numeric_owner=False):
            if not path:
                path = os.getcwd()
            self._safetarfile_check(path)
            super().extractall(path, members,
                               numeric_owner=numeric_owner)

        def _safetarfile_check(self, extraction_path):
            # Resolve the extraction path to an absolute path
            resolved_extraction_path = self._resolve_path(extraction_path)
            
            for tarinfo in self.__iter__():
                if self._is_traversal_attempt(tarinfo=tarinfo):
                    raise ExtractError(
                        "Attempted directory traversal for "
                        f"member: {tarinfo.name}")
                if self._is_unsafe_symlink(tarinfo=tarinfo, 
                                          extraction_path=resolved_extraction_path):
                    raise ExtractError(
                        "Attempted directory traversal via symlink for "
                        f"member: {tarinfo.linkname}")
                if self._is_unsafe_link(tarinfo=tarinfo,
                                       extraction_path=resolved_extraction_path):
                    raise ExtractError(
                        "Attempted directory traversal via link for "
                        f"member: {tarinfo.linkname}")

        def _resolve_path(self, path):
            return os.path.realpath(os.path.abspath(path))

        def _is_path_in_dir(self, resolved_path, basedir):
            # Ensure both paths are resolved
            if not os.path.isabs(resolved_path):
                resolved_path = os.path.abspath(resolved_path)
            if not os.path.isabs(basedir):
                basedir = os.path.abspath(basedir)
            
            # Normalize both paths to handle symlinks consistently
            resolved_path = os.path.realpath(resolved_path)
            basedir = os.path.realpath(basedir)
            
            # Ensure basedir ends with separator for proper prefix matching
            if not basedir.endswith(os.sep):
                basedir = basedir + os.sep
            
            # Check if resolved_path is within basedir
            return resolved_path.startswith(basedir) or resolved_path == basedir.rstrip(os.sep)

        def _is_traversal_attempt(self, tarinfo):
            # Check for absolute paths
            if tarinfo.name.startswith(os.sep):
                return True
            # Check for parent directory references
            if ".." + os.sep in tarinfo.name or tarinfo.name.endswith(".."):
                return True
            # Normalize and check the path
            normalized = os.path.normpath(tarinfo.name)
            if normalized.startswith("..") or os.sep + ".." in normalized:
                return True
            return False

        def _is_unsafe_symlink(self, tarinfo, extraction_path):
            if tarinfo.issym():
                # Get the directory where the symlink will be created
                symlink_location = os.path.join(extraction_path, tarinfo.name)
                symlink_dir = os.path.dirname(symlink_location)
                
                # Resolve where the symlink target would point to
                # The linkname is relative to the symlink's location
                symlink_target = os.path.normpath(
                    os.path.join(symlink_dir, tarinfo.linkname))
                
                # Check if the target is outside the extraction directory
                if not self._is_path_in_dir(symlink_target, extraction_path):
                    return True
            return False

        def _is_unsafe_link(self, tarinfo, extraction_path):
            if tarinfo.islnk():
                # Hard links reference files within the archive by path
                # The linkname is relative to the extraction directory
                link_target = os.path.join(extraction_path, tarinfo.linkname)
                
                # Check if the target is outside the extraction directory
                if not self._is_path_in_dir(link_target, extraction_path):
                    return True
            return False


open = TarFile.open
