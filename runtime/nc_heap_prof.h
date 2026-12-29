/* Lightweight, strict ISO C99 heap profiler header for Nomancry runtime diagnostics.
 *
 * Features:
 *   - Tracks total allocs/frees, live allocs/bytes, peak bytes, total bytes allocated
 *   - Per-allocation tag tracking for leak reporting (text and JSON)
 *   - Zero external dependencies; compiles cleanly under -std=c99 -Wall -Wextra -Werror
 *   - Optional thread safety via -DNC_HEAP_PROF_THREADSAFE (POSIX pthread / Win32 CS)
 *   - Zero-overhead compile-out via -DNC_HEAP_PROF_DISABLE=1
 *
 * Usage:
 *   #include "nc_heap_prof.h"
 *   void* p = NC_HP_MALLOC(128, "vec_i64");
 *   NC_HP_FREE(p);
 *   nc_hp_dump_report(stderr);
 *   nc_hp_shutdown();
 */

#ifndef NC_HEAP_PROF_H
#define NC_HEAP_PROF_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t total_allocs;
    uint64_t total_frees;
    uint64_t live_allocs;
    size_t live_bytes;
    size_t peak_bytes;
    uint64_t total_bytes_allocated;
} nc_hp_stats_t;

#if defined(NC_HEAP_PROF_DISABLE) && NC_HEAP_PROF_DISABLE

static inline void* nc_hp_alloc(size_t size, const char* tag) {
    (void)tag;
    return malloc(size);
}
static inline void* nc_hp_calloc(size_t nmemb, size_t size, const char* tag) {
    (void)tag;
    return calloc(nmemb, size);
}
static inline void* nc_hp_realloc(void* ptr, size_t size, const char* tag) {
    (void)tag;
    return realloc(ptr, size);
}
static inline void nc_hp_free(void* ptr) {
    free(ptr);
}
static inline void nc_hp_stats(nc_hp_stats_t* out) {
    if (out) memset(out, 0, sizeof(*out));
}
static inline void nc_hp_reset(void) {}
static inline void nc_hp_shutdown(void) {}
static inline void nc_hp_dump_report(FILE* out) {
    if (out) fprintf(out, "[nc_heap_prof] disabled\n");
}
static inline void nc_hp_dump_json(FILE* out) {
    if (out) fprintf(out, "{\"enabled\":false}\n");
}

#else /* !NC_HEAP_PROF_DISABLE */

#if defined(NC_HEAP_PROF_THREADSAFE)
#  if defined(_WIN32)
#    include <windows.h>
     static CRITICAL_SECTION nc_hp_cs_;
     static LONG nc_hp_cs_init_ = 0;
     static inline void nc_hp_lock(void) {
         if (InterlockedCompareExchange(&nc_hp_cs_init_, 1, 0) == 0) {
             InitializeCriticalSection(&nc_hp_cs_);
             InterlockedExchange(&nc_hp_cs_init_, 2);
         } else {
             while (InterlockedCompareExchange(&nc_hp_cs_init_, 2, 2) != 2) {}
         }
         EnterCriticalSection(&nc_hp_cs_);
     }
     static inline void nc_hp_unlock(void) {
         LeaveCriticalSection(&nc_hp_cs_);
     }
#  else
#    include <pthread.h>
     static pthread_mutex_t nc_hp_mu_ = PTHREAD_MUTEX_INITIALIZER;
     static inline void nc_hp_lock(void) { (void)pthread_mutex_lock(&nc_hp_mu_); }
     static inline void nc_hp_unlock(void) { (void)pthread_mutex_unlock(&nc_hp_mu_); }
#  endif
#else
static inline void nc_hp_lock(void) {}
static inline void nc_hp_unlock(void) {}
#endif

typedef struct {
    void* ptr;
    size_t size;
    const char* tag;
    unsigned char state; /* 0 = empty, 1 = occupied, 2 = tombstone */
} nc_hp_entry_t;

typedef struct {
    nc_hp_entry_t* tab;
    size_t cap;
    size_t used;
    nc_hp_stats_t stats;
} nc_hp_state_t;

static nc_hp_state_t nc_hp_g_ = { NULL, 0, 0, { 0, 0, 0, 0, 0, 0 } };

static inline size_t nc_hp_hash_ptr(const void* ptr) {
    uintptr_t x = (uintptr_t)ptr;
    x ^= x >> 16;
    x *= (uintptr_t)0x45d9f3bU;
    x ^= x >> 16;
    return (size_t)x;
}

static inline int nc_hp_rehash(size_t new_cap) {
    nc_hp_entry_t* ntab = (nc_hp_entry_t*)calloc(new_cap, sizeof(nc_hp_entry_t));
    size_t i;
    if (!ntab) return 0;
    if (nc_hp_g_.tab) {
        for (i = 0; i < nc_hp_g_.cap; i++) {
            if (nc_hp_g_.tab[i].state == 1) {
                size_t mask = new_cap - 1U;
                size_t idx = nc_hp_hash_ptr(nc_hp_g_.tab[i].ptr) & mask;
                while (ntab[idx].state == 1) {
                    idx = (idx + 1U) & mask;
                }
                ntab[idx] = nc_hp_g_.tab[i];
            }
        }
        free(nc_hp_g_.tab);
    }
    nc_hp_g_.tab = ntab;
    nc_hp_g_.cap = new_cap;
    nc_hp_g_.used = (size_t)nc_hp_g_.stats.live_allocs;
    return 1;
}

static inline void nc_hp_record_alloc(void* ptr, size_t size, const char* tag) {
    size_t mask, idx, first_tomb;
    if (!ptr) return;
    nc_hp_lock();
    if (nc_hp_g_.cap == 0 || (nc_hp_g_.used + 1U) * 10U >= nc_hp_g_.cap * 7U) {
        size_t next_cap = nc_hp_g_.cap == 0 ? 128U : nc_hp_g_.cap * 2U;
        if (!nc_hp_rehash(next_cap)) {
            nc_hp_unlock();
            return;
        }
    }
    mask = nc_hp_g_.cap - 1U;
    idx = nc_hp_hash_ptr(ptr) & mask;
    first_tomb = nc_hp_g_.cap;
    while (nc_hp_g_.tab[idx].state != 0) {
        if (nc_hp_g_.tab[idx].state == 1 && nc_hp_g_.tab[idx].ptr == ptr) {
            size_t old_sz = nc_hp_g_.tab[idx].size;
            if (nc_hp_g_.stats.live_bytes >= old_sz) {
                nc_hp_g_.stats.live_bytes -= old_sz;
            }
            nc_hp_g_.tab[idx].size = size;
            nc_hp_g_.tab[idx].tag = tag ? tag : "untagged";
            nc_hp_g_.stats.live_bytes += size;
            if (nc_hp_g_.stats.live_bytes > nc_hp_g_.stats.peak_bytes) {
                nc_hp_g_.stats.peak_bytes = nc_hp_g_.stats.live_bytes;
            }
            nc_hp_unlock();
            return;
        }
        if (nc_hp_g_.tab[idx].state == 2 && first_tomb == nc_hp_g_.cap) {
            first_tomb = idx;
        }
        idx = (idx + 1U) & mask;
    }
    if (first_tomb != nc_hp_g_.cap) {
        idx = first_tomb;
    } else {
        nc_hp_g_.used++;
    }
    nc_hp_g_.tab[idx].ptr = ptr;
    nc_hp_g_.tab[idx].size = size;
    nc_hp_g_.tab[idx].tag = tag ? tag : "untagged";
    nc_hp_g_.tab[idx].state = 1;

    nc_hp_g_.stats.total_allocs++;
    nc_hp_g_.stats.live_allocs++;
    nc_hp_g_.stats.live_bytes += size;
    nc_hp_g_.stats.total_bytes_allocated += (uint64_t)size;
    if (nc_hp_g_.stats.live_bytes > nc_hp_g_.stats.peak_bytes) {
        nc_hp_g_.stats.peak_bytes = nc_hp_g_.stats.live_bytes;
    }
    nc_hp_unlock();
}

static inline size_t nc_hp_record_free(void* ptr) {
    size_t mask, idx, old_sz = 0;
    if (!ptr) return 0;
    nc_hp_lock();
    if (nc_hp_g_.cap == 0 || !nc_hp_g_.tab) {
        nc_hp_unlock();
        return 0;
    }
    mask = nc_hp_g_.cap - 1U;
    idx = nc_hp_hash_ptr(ptr) & mask;
    while (nc_hp_g_.tab[idx].state != 0) {
        if (nc_hp_g_.tab[idx].state == 1 && nc_hp_g_.tab[idx].ptr == ptr) {
            old_sz = nc_hp_g_.tab[idx].size;
            nc_hp_g_.tab[idx].ptr = NULL;
            nc_hp_g_.tab[idx].size = 0;
            nc_hp_g_.tab[idx].tag = NULL;
            nc_hp_g_.tab[idx].state = 2;
            nc_hp_g_.stats.total_frees++;
            if (nc_hp_g_.stats.live_allocs > 0) {
                nc_hp_g_.stats.live_allocs--;
            }
            if (nc_hp_g_.stats.live_bytes >= old_sz) {
                nc_hp_g_.stats.live_bytes -= old_sz;
            } else {
                nc_hp_g_.stats.live_bytes = 0;
            }
            break;
        }
        idx = (idx + 1U) & mask;
    }
    nc_hp_unlock();
    return old_sz;
}

static inline void* nc_hp_alloc(size_t size, const char* tag) {
    void* p = malloc(size > 0 ? size : 1U);
    if (p) {
        nc_hp_record_alloc(p, size, tag);
    }
    return p;
}

static inline void* nc_hp_calloc(size_t nmemb, size_t size, const char* tag) {
    size_t total;
    void* p;
    if (nmemb != 0 && size > SIZE_MAX / nmemb) {
        return NULL;
    }
    total = nmemb * size;
    p = calloc(nmemb > 0 ? nmemb : 1U, size > 0 ? size : 1U);
    if (p) {
        nc_hp_record_alloc(p, total, tag);
    }
    return p;
}

static inline void nc_hp_free(void* ptr) {
    if (!ptr) return;
    (void)nc_hp_record_free(ptr);
    free(ptr);
}

static inline void* nc_hp_realloc(void* ptr, size_t size, const char* tag) {
    void* np;
    int had_entry = 0;
    size_t old_sz = 0;
    const char* old_tag = NULL;
    uintptr_t old_addr = (uintptr_t)ptr;
    if (!ptr) {
        return nc_hp_alloc(size, tag);
    }
    if (size == 0) {
        nc_hp_free(ptr);
        return NULL;
    }
    nc_hp_lock();
    if (nc_hp_g_.cap > 0 && nc_hp_g_.tab) {
        size_t mask = nc_hp_g_.cap - 1U;
        size_t idx = nc_hp_hash_ptr((const void*)old_addr) & mask;
        while (nc_hp_g_.tab[idx].state != 0) {
            if (nc_hp_g_.tab[idx].state == 1 && (uintptr_t)nc_hp_g_.tab[idx].ptr == old_addr) {
                had_entry = 1;
                old_sz = nc_hp_g_.tab[idx].size;
                old_tag = nc_hp_g_.tab[idx].tag;
                nc_hp_g_.tab[idx].ptr = NULL;
                nc_hp_g_.tab[idx].size = 0;
                nc_hp_g_.tab[idx].tag = NULL;
                nc_hp_g_.tab[idx].state = 2;
                if (nc_hp_g_.stats.live_allocs > 0) {
                    nc_hp_g_.stats.live_allocs--;
                }
                if (nc_hp_g_.stats.live_bytes >= old_sz) {
                    nc_hp_g_.stats.live_bytes -= old_sz;
                } else {
                    nc_hp_g_.stats.live_bytes = 0;
                }
                if (nc_hp_g_.stats.total_allocs > 0) {
                    nc_hp_g_.stats.total_allocs--;
                }
                nc_hp_g_.stats.total_bytes_allocated -=
                    (nc_hp_g_.stats.total_bytes_allocated >= (uint64_t)old_sz)
                        ? (uint64_t)old_sz
                        : nc_hp_g_.stats.total_bytes_allocated;
                break;
            }
            idx = (idx + 1U) & mask;
        }
    }
    nc_hp_unlock();

    np = realloc(ptr, size);
    if (!np) {
        if (had_entry) {
            nc_hp_record_alloc((void*)old_addr, old_sz, old_tag);
        }
        return NULL;
    }
    nc_hp_record_alloc(np, size, tag ? tag : (had_entry ? old_tag : NULL));
    return np;
}

static inline void nc_hp_stats(nc_hp_stats_t* out) {
    if (!out) return;
    nc_hp_lock();
    *out = nc_hp_g_.stats;
    nc_hp_unlock();
}

static inline void nc_hp_reset(void) {
    nc_hp_lock();
    if (nc_hp_g_.tab) {
        memset(nc_hp_g_.tab, 0, nc_hp_g_.cap * sizeof(nc_hp_entry_t));
    }
    nc_hp_g_.used = 0;
    memset(&nc_hp_g_.stats, 0, sizeof(nc_hp_g_.stats));
    nc_hp_unlock();
}

static inline void nc_hp_shutdown(void) {
    nc_hp_lock();
    free(nc_hp_g_.tab);
    nc_hp_g_.tab = NULL;
    nc_hp_g_.cap = 0;
    nc_hp_g_.used = 0;
    memset(&nc_hp_g_.stats, 0, sizeof(nc_hp_g_.stats));
    nc_hp_unlock();
}

static inline void nc_hp_dump_report(FILE* out) {
    size_t i;
    if (!out) return;
    nc_hp_lock();
    fprintf(out,
            "[nc_heap_prof] total_allocs=%llu total_frees=%llu live_allocs=%llu "
            "live_bytes=%lu peak_bytes=%lu total_bytes=%llu\n",
            (unsigned long long)nc_hp_g_.stats.total_allocs,
            (unsigned long long)nc_hp_g_.stats.total_frees,
            (unsigned long long)nc_hp_g_.stats.live_allocs,
            (unsigned long)nc_hp_g_.stats.live_bytes,
            (unsigned long)nc_hp_g_.stats.peak_bytes,
            (unsigned long long)nc_hp_g_.stats.total_bytes_allocated);
    if (nc_hp_g_.stats.live_allocs > 0 && nc_hp_g_.tab) {
        fprintf(out, "[nc_heap_prof] live allocations:\n");
        for (i = 0; i < nc_hp_g_.cap; i++) {
            if (nc_hp_g_.tab[i].state == 1) {
                fprintf(out, "  - tag=%s size=%lu ptr=%p\n",
                        nc_hp_g_.tab[i].tag ? nc_hp_g_.tab[i].tag : "untagged",
                        (unsigned long)nc_hp_g_.tab[i].size,
                        nc_hp_g_.tab[i].ptr);
            }
        }
    }
    nc_hp_unlock();
}

static inline void nc_hp_write_json_escaped(FILE* out, const char* s) {
    const unsigned char* p = (const unsigned char*)(s ? s : "untagged");
    fputc('"', out);
    while (*p) {
        if (*p == '"' || *p == '\\') {
            fputc('\\', out);
            fputc((int)*p, out);
        } else if (*p < 0x20U) {
            fprintf(out, "\\u%04x", (unsigned int)*p);
        } else {
            fputc((int)*p, out);
        }
        p++;
    }
    fputc('"', out);
}

static inline void nc_hp_dump_json(FILE* out) {
    size_t i;
    int first = 1;
    if (!out) return;
    nc_hp_lock();
    fprintf(out,
            "{\"enabled\":true,\"total_allocs\":%llu,\"total_frees\":%llu,"
            "\"live_allocs\":%llu,\"live_bytes\":%lu,\"peak_bytes\":%lu,"
            "\"total_bytes_allocated\":%llu,\"leaks\":[",
            (unsigned long long)nc_hp_g_.stats.total_allocs,
            (unsigned long long)nc_hp_g_.stats.total_frees,
            (unsigned long long)nc_hp_g_.stats.live_allocs,
            (unsigned long)nc_hp_g_.stats.live_bytes,
            (unsigned long)nc_hp_g_.stats.peak_bytes,
            (unsigned long long)nc_hp_g_.stats.total_bytes_allocated);
    if (nc_hp_g_.tab) {
        for (i = 0; i < nc_hp_g_.cap; i++) {
            if (nc_hp_g_.tab[i].state == 1) {
                if (!first) fputc(',', out);
                first = 0;
                fputs("{\"tag\":", out);
                nc_hp_write_json_escaped(out, nc_hp_g_.tab[i].tag);
                fprintf(out, ",\"size\":%lu}", (unsigned long)nc_hp_g_.tab[i].size);
            }
        }
    }
    fputs("]}\n", out);
    nc_hp_unlock();
}

#endif /* NC_HEAP_PROF_DISABLE */

#define NC_HP_MALLOC(sz, tag)      nc_hp_alloc((sz), (tag))
#define NC_HP_CALLOC(n, sz, tag)   nc_hp_calloc((n), (sz), (tag))
#define NC_HP_REALLOC(p, sz, tag)  nc_hp_realloc((p), (sz), (tag))
#define NC_HP_FREE(p)              nc_hp_free((p))

#ifdef __cplusplus
}
#endif

#endif /* NC_HEAP_PROF_H */
