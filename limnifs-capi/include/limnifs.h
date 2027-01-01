/*
 * limnifs.h — stable C ABI for LimniFS (.lim) images.
 *
 * LimniFS is a content-addressed, compressed, immutable filesystem
 * image format: one `.lim` manifest plus content-named slab sidecars
 * next to it. This header exposes the reader, verifier and creator in
 * `liblimnifs` (cdylib `liblimnifs.so` / `liblimnifs.dylib` /
 * `limnifs.dll`, static `liblimnifs.a`), built from the `limnifs-capi`
 * crate of the limnifs repository.
 *
 * ABI versioning
 * --------------
 * LIMNIFS_HEADER_VERSION is the version of this header. LIMNIFS_ABI_VERSION
 * is the ABI version compiled into the library; limnifs_abi_version()
 * returns it at runtime. A caller must check that the value matches
 * LIMNIFS_ABI_VERSION before calling anything else. Incompatible ABI
 * changes bump both; backwards-compatible additions (new functions,
 * new status codes) leave them unchanged.
 *
 * Memory ownership
 * ----------------
 * - `limnifs_image *` handles are created by limnifs_open() and released
 *   with limnifs_image_free(). The pointer returned by
 *   limnifs_image_merkle_root() is borrowed from the handle and stays valid
 *   until limnifs_image_free().
 * - Strings returned through a `char **out` parameter are heap-allocated
 *   and MUST be released with limnifs_string_free(). They are always UTF-8.
 * - Byte buffers returned through `uint8_t **out_data, size_t *out_len`
 *   are heap-allocated and MUST be released with
 *   limnifs_buffer_free(data, len) using the same `len` that was returned.
 *   A zero-length result may carry a NULL data pointer.
 * - `limnifs_version()` and `limnifs_last_error()` return pointers owned by
 *   the library and must NOT be freed. `limnifs_last_error()` is valid
 *   until the next limnifs_* call on the same thread.
 * - Input strings are NUL-terminated UTF-8; paths are UTF-8. Input buffers
 *   are borrowed for the duration of the call only.
 *
 * Error handling
 * --------------
 * Every fallible function returns a `limnifs_status` (LIMNIFS_OK on
 * success). On failure the human-readable reason is available from
 * limnifs_last_error() on the calling thread. Output parameters are set to
 * NULL / zero before any work is done, so they are safe to inspect after a
 * failure. No function ever unwinds a Rust panic across the FFI boundary:
 * an internal panic is reported as LIMNIFS_ERR_PANIC.
 *
 * Thread safety
 * -------------
 * An open `limnifs_image` may be used concurrently from multiple threads
 * for read-only calls (list, stat, read, extract). limnifs_image_free()
 * and calls that take an image handle must not race with other calls on
 * the same handle. The last-error slot is per-thread.
 */

#ifndef LIMNIFS_H
#define LIMNIFS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Version of this header. Must equal limnifs_abi_version(). */
#define LIMNIFS_HEADER_VERSION 1u
/* ABI version compiled into the library. */
#define LIMNIFS_ABI_VERSION 1u

#if defined(_WIN32)
#  if defined(LIMNIFS_BUILD)
#    define LIMNIFS_API __declspec(dllexport)
#  else
#    define LIMNIFS_API __declspec(dllimport)
#  endif
#elif defined(__GNUC__) || defined(__clang__)
#  define LIMNIFS_API __attribute__((visibility("default")))
#else
#  define LIMNIFS_API
#endif

/* Status codes returned by every fallible function. New codes may be
 * added without an ABI bump; callers should treat unknown codes as a
 * generic failure and still read limnifs_last_error(). */
typedef enum limnifs_status {
    LIMNIFS_OK = 0,                    /* success */
    LIMNIFS_ERR_INVALID_ARGUMENT = 1,  /* NULL/invalid pointer or UTF-8 */
    LIMNIFS_ERR_IO = 2,                /* filesystem I/O failure */
    LIMNIFS_ERR_CORRUPT = 3,           /* malformed image / manifest */
    LIMNIFS_ERR_NOT_FOUND = 4,         /* path not present in the image */
    LIMNIFS_ERR_UNSUPPORTED = 5,       /* feature or operation unavailable */
    LIMNIFS_ERR_CONFIG = 6,            /* invalid configuration / profile */
    LIMNIFS_ERR_PANIC = 7,             /* internal panic caught at the ABI */
    LIMNIFS_ERR_ALLOC = 8              /* allocation failure / size overflow */
} limnifs_status;

/* Opaque handle to an opened image. */
typedef struct limnifs_image limnifs_image;

/* Library version string, e.g. "0.4.17". Static storage; do not free. */
LIMNIFS_API const char *limnifs_version(void);

/* ABI version compiled into the library (must equal LIMNIFS_ABI_VERSION). */
LIMNIFS_API uint32_t limnifs_abi_version(void);

/* Last error message on the calling thread ("" when none). Borrowed,
 * NUL-terminated UTF-8; valid until the next limnifs_* call on this
 * thread. Never NULL. */
LIMNIFS_API const char *limnifs_last_error(void);

/* ------------------------------------------------------------------ */
/* Image handles                                                       */
/* ------------------------------------------------------------------ */

/* Open an image from its `.lim` manifest path.
 *
 * The manifest and its metadata (inline or external sidecar) are parsed
 * and their Merkle root is recomputed. If every slab sidecar declared by
 * the manifest is present next to it, the full reader is opened (content
 * reads work). If slab sidecars are absent — a manifest-only image —
 * the image opens in manifest-only mode: list/stat and manifest
 * verification work, while read/extract and deep verify return
 * LIMNIFS_ERR_UNSUPPORTED (check limnifs_image_is_manifest_only()).
 *
 * On success `*out_image` receives a new handle (release with
 * limnifs_image_free). On failure `*out_image` is NULL. */
LIMNIFS_API limnifs_status limnifs_open(const char *manifest_path,
                                        limnifs_image **out_image);

/* Release an image handle. NULL is a no-op. */
LIMNIFS_API void limnifs_image_free(limnifs_image *image);

/* Recomputed ManifestRoot ("b3:...") of the opened image. Borrowed from
 * the handle; valid until limnifs_image_free(). NULL if image is NULL. */
LIMNIFS_API const char *limnifs_image_merkle_root(const limnifs_image *image);

/* 1 if the image was opened in manifest-only mode (no local slab
 * sidecars), 0 if the full reader is available, -1 if image is NULL. */
LIMNIFS_API int32_t limnifs_image_is_manifest_only(const limnifs_image *image);

/* ------------------------------------------------------------------ */
/* Metadata queries                                                    */
/* ------------------------------------------------------------------ */

/* Every live path in the image as a JSON array, sorted by path (the
 * root directory is omitted):
 *   [{"path":"...","inode":1,"mode":33188,"size":11,"mtime_ns":0,
 *     "kind":"file"}, ...]
 * `kind` is one of "file", "dir", "symlink", "other". Paths use forward
 * slashes. `*out_json` must be released with limnifs_string_free. */
LIMNIFS_API limnifs_status limnifs_list_json(const limnifs_image *image,
                                             char **out_json);

/* One path as a JSON object of the same shape as a limnifs_list_json
 * entry (and with the same normalized path spelling). Returns
 * LIMNIFS_ERR_NOT_FOUND when the path is not in the image. */
LIMNIFS_API limnifs_status limnifs_stat_json(const limnifs_image *image,
                                             const char *path,
                                             char **out_json);

/* ------------------------------------------------------------------ */
/* Content reads                                                       */
/* ------------------------------------------------------------------ */

/* Read a regular file's full plaintext. `*out_data` must be released
 * with limnifs_buffer_free(*out_data, *out_len). Returns
 * LIMNIFS_ERR_UNSUPPORTED for a manifest-only (no local slabs) image. */
LIMNIFS_API limnifs_status limnifs_read_file(const limnifs_image *image,
                                             const char *path,
                                             uint8_t **out_data,
                                             size_t *out_len);

/* Read up to `length` bytes starting at `offset` from a regular file.
 * Beyond EOF the returned length is shortened (0 at or past EOF, which
 * is success with a NULL buffer). Seekable drops decode only the
 * covering frames. Same ownership and manifest-only rules as
 * limnifs_read_file. */
LIMNIFS_API limnifs_status limnifs_read_range(const limnifs_image *image,
                                              const char *path,
                                              uint64_t offset,
                                              size_t length,
                                              uint8_t **out_data,
                                              size_t *out_len);

/* ------------------------------------------------------------------ */
/* Extraction                                                          */
/* ------------------------------------------------------------------ */

/* Extract the whole live tree under `dest_dir` (created if needed).
 * Regular files, directories, symlinks and hardlinks are written with
 * their stored permission bits and mtime (best effort per platform;
 * uid/gid and extended attributes are not applied). Returns
 * LIMNIFS_ERR_UNSUPPORTED for a manifest-only image. */
LIMNIFS_API limnifs_status limnifs_extract(const limnifs_image *image,
                                           const char *dest_dir);

/* Extract one regular file to `dest_path` (parent directories are
 * created). Permission bits and mtime are applied best effort. Returns
 * LIMNIFS_NOT_FOUND when `path` is not in the image and
 * LIMNIFS_ERR_UNSUPPORTED for a manifest-only image. */
LIMNIFS_API limnifs_status limnifs_extract_file(const limnifs_image *image,
                                                const char *path,
                                                const char *dest_path);

/* ------------------------------------------------------------------ */
/* Verification                                                        */
/* ------------------------------------------------------------------ */

/* Recompute the ManifestRoot of the manifest file at `manifest_path`
 * from its section bytes (no slab access needed; works on manifest-only
 * images). On success `*out_root` receives "b3:..." (free with
 * limnifs_string_free). */
LIMNIFS_API limnifs_status limnifs_verify_manifest(const char *manifest_path,
                                                   char **out_root);

/* Same as limnifs_verify_manifest, over an in-memory manifest buffer.
 * `len` may be 0 only when `manifest` is NULL. */
LIMNIFS_API limnifs_status limnifs_verify_manifest_bytes(const uint8_t *manifest,
                                                         size_t len,
                                                         char **out_root);

/* Deep verification of an opened image: recompute the Merkle root, check
 * every drop referenced by the metadata exists in the local slabs, and
 * decode + BLAKE3-hash every stored drop. Returns a JSON object:
 *   {"ok":true,"merkle_root":"b3:...","slabs":2,
 *    "drops_verified":42,"drops_failed":[],"missing_drops":[],
 *    "plaintext_bytes":12345}
 * `drops_failed` entries are "b3:<id>: <reason>" strings; both lists are
 * sorted. Returns LIMNIFS_ERR_UNSUPPORTED for a manifest-only image.
 * `*out_report_json` must be released with limnifs_string_free. */
LIMNIFS_API limnifs_status limnifs_verify_deep(const limnifs_image *image,
                                               char **out_report_json);

/* ------------------------------------------------------------------ */
/* Creation                                                            */
/* ------------------------------------------------------------------ */

/* Pack the directory tree at `src_dir` into a new image: the manifest is
 * written to `out_manifest_path` and its slab (plus optional metadata /
 * parity) sidecars are written next to it under the names the manifest
 * references. `profile` is a built-in profile name ("balanced",
 * "max-speed", "max-ratio", ...) or NULL/"" for the default v0.1
 * configuration. On success `*out_root` receives the image's
 * ManifestRoot ("b3:..."; free with limnifs_string_free). */
LIMNIFS_API limnifs_status limnifs_create_from_directory(const char *src_dir,
                                                         const char *out_manifest_path,
                                                         const char *profile,
                                                         char **out_root);

/* ------------------------------------------------------------------ */
/* Memory management                                                   */
/* ------------------------------------------------------------------ */

/* Free a string returned through a `char **out` parameter. NULL is a
 * no-op. Never pass a pointer from limnifs_version() or
 * limnifs_last_error() or a pointer owned by an image handle. */
LIMNIFS_API void limnifs_string_free(char *s);

/* Free a buffer returned through a `uint8_t **out_data, size_t *out_len`
 * parameter, passing the returned length. NULL/no length is a no-op. */
LIMNIFS_API void limnifs_buffer_free(uint8_t *data, size_t len);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* LIMNIFS_H */
