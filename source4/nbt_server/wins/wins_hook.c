/* 
   Unix SMB/CIFS implementation.

   wins hook feature, we run a specified script
   which can then do some custom actions

   Copyright (C) Stefan Metzmacher	2005
      
   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.
   
   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.
   
   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#include "includes.h"
#include "nbt_server/nbt_server.h"
#include "nbt_server/wins/winsdb.h"
#include "system/filesys.h"
#include "lib/util/util_net.h"

static const char *wins_hook_action_string(enum wins_hook_action action)
{
	switch (action) {
	case WINS_HOOK_ADD:	return "add";
	case WINS_HOOK_MODIFY:	return "refresh";
	case WINS_HOOK_DELETE:	return "delete";
	}

	return "unknown";
}

/*
 * Validate NetBIOS name to prevent command injection.
 * NetBIOS names should be alphanumeric with limited special chars.
 * We allow: A-Z, a-z, 0-9, hyphen, underscore, period, dollar sign, space
 * and reject anything else including shell metacharacters.
 */
static bool is_valid_netbios_name(const char *name)
{
	size_t i, len;
	
	if (name == NULL) {
		return false;
	}
	
	len = strlen(name);
	
	/* NetBIOS names are limited to 15 characters (plus type byte) */
	if (len == 0 || len > 15) {
		return false;
	}
	
	for (i = 0; i < len; i++) {
		char c = name[i];
		/* Allow alphanumeric, space, hyphen, underscore, period, dollar */
		if (!((c >= 'A' && c <= 'Z') ||
		      (c >= 'a' && c <= 'z') ||
		      (c >= '0' && c <= '9') ||
		      c == '-' || c == '_' || c == '.' || c == '$' || c == ' ')) {
			return false;
		}
	}
	
	return true;
}

void wins_hook(struct winsdb_handle *h, const struct winsdb_record *rec, 
	       enum wins_hook_action action, const char *wins_hook_script)
{
	uint32_t i, length;
	int child;
	char **argv = NULL;
	uint32_t argc;
	char *type_str = NULL;
	char *expire_str = NULL;
	TALLOC_CTX *tmp_mem = NULL;

	if (!wins_hook_script || !wins_hook_script[0]) return;

	tmp_mem = talloc_new(h);
	if (!tmp_mem) goto failed;

	length = winsdb_addr_list_length(rec->addresses);

	if (action == WINS_HOOK_MODIFY && length < 1) {
		action = WINS_HOOK_DELETE;
	}

	/* Validate the NetBIOS name to prevent command injection */
	if (!is_valid_netbios_name(rec->name->name)) {
		DEBUG(0,("WINS hook: invalid NetBIOS name '%s' - rejected for security\n",
			 rec->name->name));
		goto failed;
	}

	/* Validate all IP addresses */
	for (i = 0; rec->addresses[i]; i++) {
		if (!is_ipaddress(rec->addresses[i]->address)) {
			DEBUG(0,("WINS hook: invalid IP address '%s' - rejected for security\n",
				 rec->addresses[i]->address));
			goto failed;
		}
	}

	/* Build argument array for direct execution (no shell) */
	/* argc = script + action + name + type + expire_time + addresses + NULL */
	argc = 5 + length + 1;
	argv = talloc_zero_array(tmp_mem, char *, argc);
	if (!argv) goto failed;

	argv[0] = talloc_strdup(tmp_mem, wins_hook_script);
	if (!argv[0]) goto failed;

	argv[1] = talloc_strdup(tmp_mem, wins_hook_action_string(action));
	if (!argv[1]) goto failed;

	argv[2] = talloc_strdup(tmp_mem, rec->name->name);
	if (!argv[2]) goto failed;

	type_str = talloc_asprintf(tmp_mem, "%02x", rec->name->type);
	if (!type_str) goto failed;
	argv[3] = type_str;

	expire_str = talloc_asprintf(tmp_mem, "%ld", (long int) rec->expire_time);
	if (!expire_str) goto failed;
	argv[4] = expire_str;

	/* Add addresses */
	for (i = 0; rec->addresses[i]; i++) {
		argv[5 + i] = talloc_strdup(tmp_mem, rec->addresses[i]->address);
		if (!argv[5 + i]) goto failed;
	}

	argv[5 + length] = NULL;

	DEBUG(10,("call wins hook script '%s' with action '%s' for name '%s'\n",
		  wins_hook_script, wins_hook_action_string(action), rec->name->name));

	/* signal handling in posix really sucks - doing this in a library
	   affects the whole app, but what else to do?? */
	signal(SIGCHLD, SIG_IGN);

	child = fork();
	if (child == (pid_t)-1) {
		goto failed;
	}

	if (child == 0) {
		/* TODO: close file handles */
		/* Execute the script directly without shell to prevent injection */
		execv(argv[0], argv);
		/* If execv fails, exit immediately */
		_exit(127);
	}

	talloc_free(tmp_mem);
	return;
failed:
	talloc_free(tmp_mem);
	DEBUG(0,("FAILED: calling wins hook '%s'\n", wins_hook_script));
}
