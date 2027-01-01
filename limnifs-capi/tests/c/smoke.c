/*
 * C ABI smoke test for liblimnifs (limnifs-capi).
 *
 * Exercises the whole round-trip through the public header:
 * create from a directory -> verify manifest root -> open -> list/stat
 * -> read full + ranged bytes -> extract tree + one file -> deep verify
 * -> error path (NOT_FOUND + last_error) -> free everything.
 *
 * Build and run with `limnifs-capi/tests/c/run.sh` (which builds the
 * library first and passes a scratch directory as argv[1]).
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "limnifs.h"

#define BIG_LEN 30000u

static int failures = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL: %s (smoke.c:%d)\n", (msg), __LINE__);       \
            failures++;                                                        \
        }                                                                      \
    } while (0)

static void expect_ok(limnifs_status status, const char *what) {
    if (status != LIMNIFS_OK) {
        fprintf(stderr, "FAIL: %s -> status %d: %s\n", what, (int)status,
                limnifs_last_error());
        failures++;
    }
}

static int write_bytes(const char *path, const uint8_t *data, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) {
        fprintf(stderr, "FAIL: fopen(%s): %s\n", path, strerror(errno));
        failures++;
        return 0;
    }
    if (len > 0 && fwrite(data, 1, len, f) != len) {
        fprintf(stderr, "FAIL: fwrite(%s): %s\n", path, strerror(errno));
        failures++;
        fclose(f);
        return 0;
    }
    fclose(f);
    return 1;
}

static size_t read_bytes(const char *path, uint8_t *buf, size_t cap) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "FAIL: fopen(%s): %s\n", path, strerror(errno));
        failures++;
        return 0;
    }
    size_t n = fread(buf, 1, cap, f);
    fclose(f);
    return n;
}

static uint8_t big_pattern(size_t i) {
    return (uint8_t)((i * 37u + 11u) % 251u);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <workdir>\n", argv[0]);
        return 2;
    }
    const char *work = argv[1];
    char src_dir[1024];
    char sub_dir[1024];
    char hello_path[1024];
    char big_path[1024];
    char image_path[1024];
    char extract_dir[1024];
    char one_dest[1024];
    char extracted_hello[1024];
    char extracted_big[1024];
    char one_parent[1024];

    snprintf(src_dir, sizeof(src_dir), "%s/src", work);
    snprintf(sub_dir, sizeof(sub_dir), "%s/sub", src_dir);
    snprintf(hello_path, sizeof(hello_path), "%s/hello.txt", src_dir);
    snprintf(big_path, sizeof(big_path), "%s/big.bin", sub_dir);
    snprintf(image_path, sizeof(image_path), "%s/img.lim", work);
    snprintf(extract_dir, sizeof(extract_dir), "%s/out", work);
    snprintf(one_parent, sizeof(one_parent), "%s/one-on-side", work);
    snprintf(one_dest, sizeof(one_dest), "%s/hello.txt", one_parent);
    snprintf(extracted_hello, sizeof(extracted_hello), "%s/hello.txt", extract_dir);
    snprintf(extracted_big, sizeof(extracted_big), "%s/sub/big.bin", extract_dir);

    if (mkdir(src_dir, 0755) != 0 || mkdir(sub_dir, 0755) != 0) {
        fprintf(stderr, "FAIL: mkdir(%s): %s\n", src_dir, strerror(errno));
        return 1;
    }
    const char hello[] = "hello limni\n";
    if (!write_bytes(hello_path, (const uint8_t *)hello, sizeof(hello) - 1)) {
        return 1;
    }
    uint8_t *big = malloc(BIG_LEN);
    if (!big) {
        fprintf(stderr, "FAIL: malloc\n");
        return 1;
    }
    for (size_t i = 0; i < BIG_LEN; i++) {
        big[i] = big_pattern(i);
    }
    if (!write_bytes(big_path, big, BIG_LEN)) {
        free(big);
        return 1;
    }

    CHECK(limnifs_abi_version() == LIMNIFS_ABI_VERSION, "abi version");
    CHECK(limnifs_version() != NULL && limnifs_version()[0] != '\0', "version");

    /* create */
    char *root = NULL;
    expect_ok(limnifs_create_from_directory(src_dir, image_path, NULL, &root),
              "create_from_directory");
    CHECK(root != NULL && strncmp(root, "b3:", 3) == 0, "root prefix");

    /* verify_manifest (manifest-only path) */
    char *root2 = NULL;
    expect_ok(limnifs_verify_manifest(image_path, &root2), "verify_manifest");
    CHECK(root != NULL && root2 != NULL && strcmp(root, root2) == 0,
          "verify_manifest root matches create root");
    limnifs_string_free(root2);

    /* open */
    limnifs_image *img = NULL;
    expect_ok(limnifs_open(image_path, &img), "open");
    CHECK(img != NULL, "open handle");
    if (!img || !root) {
        free(big);
        limnifs_string_free(root);
        return 1;
    }
    CHECK(limnifs_image_is_manifest_only(img) == 0, "full image");
    CHECK(strcmp(limnifs_image_merkle_root(img), root) == 0, "image root");

    /* list */
    char *list = NULL;
    expect_ok(limnifs_list_json(img, &list), "list_json");
    CHECK(list != NULL && strstr(list, "\"hello.txt\"") != NULL,
          "list contains hello.txt");
    CHECK(list != NULL && strstr(list, "\"sub/big.bin\"") != NULL,
          "list contains sub/big.bin");
    limnifs_string_free(list);

    /* stat */
    char *stat = NULL;
    expect_ok(limnifs_stat_json(img, "sub/big.bin", &stat), "stat_json");
    CHECK(stat != NULL && strstr(stat, "\"size\":30000") != NULL,
          "stat reports big.bin size");
    limnifs_string_free(stat);

    /* read_file */
    uint8_t *data = NULL;
    size_t len = 0;
    expect_ok(limnifs_read_file(img, "hello.txt", &data, &len), "read_file hello");
    CHECK(len == sizeof(hello) - 1 && data != NULL &&
              memcmp(data, hello, sizeof(hello) - 1) == 0,
          "hello.txt bytes");
    limnifs_buffer_free(data, len);

    data = NULL;
    len = 0;
    expect_ok(limnifs_read_file(img, "sub/big.bin", &data, &len), "read_file big");
    CHECK(len == BIG_LEN && data != NULL && memcmp(data, big, BIG_LEN) == 0,
          "big.bin bytes");
    limnifs_buffer_free(data, len);

    /* read_range */
    data = NULL;
    len = 0;
    expect_ok(limnifs_read_range(img, "sub/big.bin", 100, 16, &data, &len),
              "read_range");
    CHECK(len == 16 && data != NULL && memcmp(data, big + 100, 16) == 0,
          "range bytes");
    limnifs_buffer_free(data, len);

    /* extract tree */
    expect_ok(limnifs_extract(img, extract_dir), "extract");
    uint8_t *buf = malloc(BIG_LEN + 16);
    if (buf) {
        size_t n = read_bytes(extracted_hello, buf, BIG_LEN + 16);
        CHECK(n == sizeof(hello) - 1 &&
                  memcmp(buf, hello, sizeof(hello) - 1) == 0,
              "extracted hello.txt");
        n = read_bytes(extracted_big, buf, BIG_LEN + 16);
        CHECK(n == BIG_LEN && memcmp(buf, big, BIG_LEN) == 0,
              "extracted big.bin");
        free(buf);
    }

    /* extract one file (parent directories created) */
    expect_ok(limnifs_extract_file(img, "hello.txt", one_dest), "extract_file");
    {
        uint8_t small[64];
        size_t n = read_bytes(one_dest, small, sizeof(small));
        CHECK(n == sizeof(hello) - 1 &&
                  memcmp(small, hello, sizeof(hello) - 1) == 0,
              "extract_file bytes");
    }

    /* deep verify */
    char *report = NULL;
    expect_ok(limnifs_verify_deep(img, &report), "verify_deep");
    CHECK(report != NULL && strstr(report, "\"ok\":true") != NULL,
          "deep verify ok");
    CHECK(report != NULL && strstr(report, root) != NULL,
          "deep verify carries the root");
    limnifs_string_free(report);

    /* error path: missing path -> NOT_FOUND, out reset, last_error set */
    char *missing = NULL;
    limnifs_status missing_status = limnifs_stat_json(img, "nope.txt", &missing);
    CHECK(missing_status == LIMNIFS_ERR_NOT_FOUND, "missing stat is NOT_FOUND");
    CHECK(missing == NULL, "missing stat out is NULL");
    CHECK(limnifs_last_error()[0] != '\0', "last_error is set");

    /* NULL out slot -> INVALID_ARGUMENT */
    CHECK(limnifs_list_json(img, NULL) == LIMNIFS_ERR_INVALID_ARGUMENT,
          "NULL out slot is INVALID_ARGUMENT");

    limnifs_image_free(img);
    limnifs_string_free(root);
    free(big);

    if (failures != 0) {
        fprintf(stderr, "c api smoke: %d check(s) failed\n", failures);
        return 1;
    }
    printf("c api smoke: ok\n");
    return 0;
}
