#include <assert.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define OPEN_NEEDS_MODE(flags) ((flags & O_CREAT) || (flags & O_TMPFILE))

/* nop */
static bool apply_path_overrides(char **path) {
	return false;
}

typedef bool (apply_path_overrides_func_type)(char **);
static apply_path_overrides_func_type *apply_path_overrides_func = apply_path_overrides;

/* call this to set an overrides function */
void libc_bio_set_apply_path_overrides_func(apply_path_overrides_func_type *func)
{
	apply_path_overrides_func = func;
}

/* for the stat family: returns the path to use, *to_free is set when it was allocated */
const char *bionic_override_path(const char *path, char **to_free)
{
	char *new_path = (char *)path;

	*to_free = (*apply_path_overrides_func)(&new_path) ? new_path : NULL;
	return new_path;
}

/* Owner-configurable environment disguise for apps whose anti-tamper/RASP code
 * inspects the process. Both are OFF unless their environment variable is set, so
 * the shipped engine behaves exactly as before for every app, and an app's result
 * only changes when the owner turns a knob on per app. See the fork's
 * docs/environment-disguise.md and the GMS/integrity decision record.
 *   ATL_TRACE_OPEN=1      log every opened path to stderr (what does the app read?)
 *   ATL_FAKE_MAPS=<file>  serve <file> in place of this process's /proc/self/maps
 * The map a protection library reads under ATL lists glibc/GTK objects that reveal
 * the non-Android process; ATL_FAKE_MAPS points it at an Android-like dump so the
 * check passes. */
static void atl_trace_open(const char *fn, const char *path)
{
	static int on = -1;
	if (on == -1)
		on = getenv("ATL_TRACE_OPEN") ? 1 : 0;
	if (on)
		fprintf(stderr, "ATL_%s %s\n", fn, path);
}

static const char *atl_fake_maps_path(const char *path)
{
	static const char *env;
	static int inited;
	if (!inited) { env = getenv("ATL_FAKE_MAPS"); inited = 1; }
	if (!env || !*env)
		return NULL;
	if (!strcmp(path, "/proc/self/maps"))
		return env;
	char own[64];
	snprintf(own, sizeof(own), "/proc/%d/maps", getpid());
	if (!strcmp(path, own))
		return env;
	return NULL;
}

/* open and fopen overrides */
int bionic_open(char *path, int oflag, ...)
{
	int fd;
	int mode;

	bool free_path = (*apply_path_overrides_func)(&path);

	atl_trace_open("OPEN", path);
	{
		const char *fake = atl_fake_maps_path(path);
		if (fake) {
			int ffd = open(fake, O_RDONLY);
			if (free_path)
				free(path);
			return ffd;
		}
	}

	// Hide TracerPid from /proc/self/status for hideous apps that check for debugger.
	// Note, since /proc/self/status doesn't get updated anymore, this may break some stuff.
	// XXX: Turn this ON/OFF with env var maybe?
	if (!strcmp(path, "/proc/self/status")) {
		static FILE *faked = NULL;

		if (!faked) {
			static char status[4096];

			{
				FILE *f = fopen(path, "rb");
				assert(f && "/proc/self/status failed to open :/");
				const size_t ret = fread(status, 1, sizeof(status), f);
				assert(ret <= sizeof(status) && "/proc/self/status doesn't fit in 4096 bytes :/");
				fclose(f);
			}

			for (char *s, *e; (s = strstr(status, "TracerPid:\t"));) {
				for (e = s; (size_t)(e - status) < sizeof(status) && *e && *e != '\n'; ++e)
					;
				memmove(s, e, sizeof(status) - (e - status));
				break;
			}

			faked = fmemopen(status, sizeof(status), "rb");
			assert(faked && "fmemopen failed :/");
		}

		return fileno(faked);
	}

	if(OPEN_NEEDS_MODE(oflag)) {
		va_list arg;
		va_start(arg, oflag);
		mode = va_arg(arg, int);
		va_end(arg);

		fd = open(path, oflag, mode);
	} else {
		fd = open(path, oflag);
	}

	if(free_path)
		free(path);

	return fd;
}

FILE *bionic_fopen(char *path, const char *restrict mode)
{
	FILE *file;
	bool free_path = (*apply_path_overrides_func)(&path);

	atl_trace_open("FOPEN", path);
	{
		const char *fake = atl_fake_maps_path(path);
		if (fake) {
			FILE *ff = fopen(fake, mode);
			if (free_path)
				free(path);
			return ff;
		}
	}

	file = fopen(path, mode);
	if(free_path)
		free(path);
	return file;
}

/* Same path overrides as open() and stat(): a directory that is served from somewhere else
 * (e.g. /system/fonts) must also be listable. */
DIR *bionic_opendir(const char *path)
{
	char *to_free;
	DIR *dir = opendir(bionic_override_path(path, &to_free));
	free(to_free);
	return dir;
}
