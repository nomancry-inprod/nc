/* Direct child processes. A token identifies a child owned by this NC program,
 * never an arbitrary OS process. Serialize token allocation and consumption. */
#ifdef _WIN32
typedef HANDLE nc_child;
typedef SRWLOCK nc_child_mutex;
#define NC_CHILD_MUTEX_INIT SRWLOCK_INIT
#define nc_child_lock() AcquireSRWLockExclusive(&nc_children.lock)
#define nc_child_unlock() ReleaseSRWLockExclusive(&nc_children.lock)

static inline wchar_t* nc_process_wide(const char* utf8) {
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, NULL, 0);
    if (n <= 0) return NULL;
    wchar_t* w = (wchar_t*)malloc(sizeof(wchar_t) * (size_t)n);
    if (w && !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, w, n)) {
        free(w);
        return NULL;
    }
    return w;
}

/* Quote each argument using Windows CRT rules. Double backslashes only
 * before a quote or the end of a quoted argument. Never truncate argv. */
static inline wchar_t* nc_process_line(const char* const* argv) {
    size_t cap = 1;
    for (size_t i = 0; argv[i]; ++i) {
        size_t n = strlen(argv[i]);
        if (n > 32767 || cap + 2 * n + 3 > 65536) return NULL;
        cap += 2 * n + 3;
    }
    char* line = (char*)malloc(cap);
    if (!line) return NULL;
    size_t pos = 0;
    for (size_t i = 0; argv[i]; ++i) {
        if (i) line[pos++] = ' ';
        line[pos++] = '"';
        size_t slashes = 0;
        for (const char* p = argv[i]; ; ++p) {
            if (*p == '\\') { ++slashes; continue; }
            if (*p == '"' || !*p) slashes *= 2;
            if (*p == '"') ++slashes;
            while (slashes) { line[pos++] = '\\'; --slashes; }
            if (!*p) break;
            line[pos++] = *p;
        }
        line[pos++] = '"';
    }
    line[pos] = 0;
    wchar_t* wide = nc_process_wide(line);
    free(line);
    return wide;
}

static inline bool nc_child_launch(const char* const* argv, nc_str cwd, bool background, nc_child* child) {
    wchar_t* line = nc_process_line(argv);
    wchar_t* dir = *cwd ? nc_process_wide(cwd) : NULL;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    BOOL ok = line && (!*cwd || dir) && CreateProcessW(NULL, line, NULL, NULL, FALSE,
        background ? CREATE_NO_WINDOW : 0, NULL, dir, &si, &pi);
    free(dir);
    free(line);
    if (!ok) return false;
    CloseHandle(pi.hThread);
    *child = pi.hProcess;
    return true;
}

static inline int64_t nc_child_wait(nc_child child, bool stop) {
    DWORD code = 0;
    if (stop && WaitForSingleObject(child, 0) == WAIT_TIMEOUT) {
        if (!TerminateProcess(child, 1) && WaitForSingleObject(child, 0) != WAIT_OBJECT_0) {
            CloseHandle(child);
            return -1;
        }
    }
    BOOL done = WaitForSingleObject(child, stop ? 5000 : INFINITE) == WAIT_OBJECT_0
                && GetExitCodeProcess(child, &code);
    CloseHandle(child);
    return done ? (int64_t)code : -1;
}
#else
#include <spawn.h>
#include <signal.h>
#include <fcntl.h>
extern char** environ;
typedef pid_t nc_child;
typedef pthread_mutex_t nc_child_mutex;
#define NC_CHILD_MUTEX_INIT PTHREAD_MUTEX_INITIALIZER
#define nc_child_lock() pthread_mutex_lock(&nc_children.lock)
#define nc_child_unlock() pthread_mutex_unlock(&nc_children.lock)

static inline bool nc_child_launch(const char* const* argv, nc_str cwd, bool background, nc_child* child) {
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions)) return false;
    int err = 0;
    if (*cwd) {
#if defined(__linux__) || defined(__APPLE__)
        err = posix_spawn_file_actions_addchdir_np(&actions, cwd);
#else
        err = ENOTSUP;
#endif
    }
    if (!err && background)
        err = posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    if (!err && background)
        err = posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    if (!err) err = posix_spawnp(child, argv[0], &actions, NULL, (char* const*)argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    return err == 0;
}

static inline pid_t nc_child_reap(pid_t child, int* status, int flags) {
    pid_t r;
    do { r = waitpid(child, status, flags); } while (r < 0 && errno == EINTR);
    return r;
}

static inline int64_t nc_child_wait(nc_child child, bool stop) {
    int status = 0;
    if (stop) {
        pid_t r = nc_child_reap(child, &status, WNOHANG);
        if (r != 0) return r == child ? 0 : -1;
        if (kill(child, SIGTERM) && errno != ESRCH) return -1;
        for (int i = 0; i < 50; ++i) {
            r = nc_child_reap(child, &status, WNOHANG);
            if (r != 0) return r == child ? 0 : -1;
            const struct timespec delay = {0, 10000000};
            nanosleep(&delay, NULL);
        }
        if (kill(child, SIGKILL) && errno != ESRCH) return -1;
    }
    if (nc_child_reap(child, &status, 0) != child) return -1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return WIFSIGNALED(status) ? 128 + WTERMSIG(status) : -1;
}
#endif

typedef struct nc_child_entry {
    int64_t token;
    nc_child child;
    struct nc_child_entry* next;
} nc_child_entry;
typedef struct {
    nc_child_mutex lock;
    int64_t serial;
    nc_child_entry* first;
} nc_child_registry;

/* Split compilation still needs a single process-wide registry. */
#if defined(NC_PROCESS_SHARED) && !defined(NC_PROCESS_OWNER)
extern nc_child_registry nc_children;
#else
#ifndef NC_PROCESS_SHARED
static
#endif
nc_child_registry nc_children = { NC_CHILD_MUTEX_INIT, 0, NULL };
#endif

static inline bool nc_proc_stop(int64_t token) {
    nc_child_lock();
    nc_child_entry** link = &nc_children.first;
    while (*link && (*link)->token != token) link = &(*link)->next;
    nc_child_entry* entry = *link;
    if (entry) *link = entry->next;
    nc_child_unlock();
    if (!entry) return false;
    int64_t result = nc_child_wait(entry->child, true);
    free(entry);
    return result >= 0;
}

static inline void nc_children_cleanup(void) {
    for (;;) {
        nc_child_lock();
        int64_t token = nc_children.first ? nc_children.first->token : 0;
        nc_child_unlock();
        if (!token) return;
        (void)nc_proc_stop(token);
    }
}

static inline int64_t nc_native_launch(nc_str exe, const char* const* args, int64_t count,
                                       nc_str cwd, bool background) {
    if (!exe || !*exe || !cwd || count < 0 || count > 65535 || (count && !args)) return -1;
    if (*cwd && !nc_policy_path_allowed(cwd)) return -1;
    if ((size_t)nc_str_len(exe) != strlen(exe) || (size_t)nc_str_len(cwd) != strlen(cwd)) return -1;
#ifdef NC_POLICY_ALLOW_CMDS
    /* Compare the whole executable name, not a shell command prefix. */
    const char* allowed = NC_POLICY_ALLOW_CMDS;
    if (allowed && *allowed) {
        bool matched = false;
        while (*allowed) {
            const char* end = strchr(allowed, ',');
            size_t len = end ? (size_t)(end - allowed) : strlen(allowed);
            if (strlen(exe) == len && !memcmp(exe, allowed, len)) { matched = true; break; }
            if (!end) break;
            allowed = end + 1;
        }
        if (!matched) return -1;
    }
#endif
    if (strchr(exe, '"')) return -1;
    const char** argv = (const char**)calloc((size_t)count + 2, sizeof(*argv));
    if (!argv) return -1;
    argv[0] = exe;
    for (int64_t i = 0; i < count; ++i) {
        argv[i+1] = args[i] ? args[i] : "";
        if ((size_t)nc_str_len(argv[i+1]) != strlen(argv[i+1])) { free(argv); return -1; }
    }
    nc_child child;
    bool launched = nc_child_launch(argv, cwd, background, &child);
    free(argv);
    if (!launched) return -1;
    if (!background) return nc_child_wait(child, false);

    nc_child_entry* entry = (nc_child_entry*)malloc(sizeof(*entry));
    nc_child_lock();
    if (!entry || nc_children.serial == INT64_MAX ||
        (nc_children.serial == 0 && atexit(nc_children_cleanup) != 0)) {
        nc_child_unlock();
        free(entry);
        (void)nc_child_wait(child, true);
        return -1;
    }
    entry->child = child;
    entry->token = ++nc_children.serial;
    int64_t token = entry->token;
    entry->next = nc_children.first;
    nc_children.first = entry;
    nc_child_unlock();
    return token;
}
