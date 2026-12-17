/* Per-block read verification, as fs-verity and dm-verity perform it on each data block read
 * from storage, emulated in user space.
 *
 *   blockverify FILE MODE NBLOCKS VERIFY [SEED]
 *     MODE    seq | rand      access order over 4 KiB blocks
 *     NBLOCKS number of blocks to read (0 = whole file)
 *     VERIFY  0 = read only, 1 = read + SHA-256 of each block + compare with a leaf table
 *
 * The leaf table (SHA-256 of every 4 KiB block) is built first and its build time reported;
 * the timed phase then reads blocks with pread() and, when VERIFY=1, hashes and compares
 * each one.  Upper Merkle levels are assumed cached, as they are after first use.
 * Output: one JSON object on stdout.
 */
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define BS 4096

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

static uint64_t rng = 88172645463325252ULL;
static uint64_t xs(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

int main(int argc, char **argv) {
    if (argc < 5) { fprintf(stderr, "usage: %s FILE seq|rand NBLOCKS VERIFY [SEED]\n", argv[0]); return 2; }
    const char *path = argv[1];
    int rnd = strcmp(argv[2], "rand") == 0;
    uint64_t nreq = strtoull(argv[3], 0, 10);
    int verify = atoi(argv[4]);
    if (argc > 5) rng = strtoull(argv[5], 0, 10) | 1;
    int fd = open(path, O_RDONLY);
    if (fd < 0) { perror("open"); return 1; }
    struct stat st; fstat(fd, &st);
    uint64_t nb = (st.st_size + BS - 1) / BS;
    unsigned char *buf = aligned_alloc(BS, BS);
    unsigned char *leaf = NULL;
    double t_leaf = 0;
    if (verify) {
        leaf = malloc(nb * 32);
        double t0 = now();
        for (uint64_t i = 0; i < nb; i++) {
            ssize_t r = pread(fd, buf, BS, (off_t)i * BS);
            if (r < BS) memset(buf + (r > 0 ? r : 0), 0, BS - (r > 0 ? r : 0));
            unsigned int l; EVP_Digest(buf, BS, leaf + i * 32, &l, EVP_sha256(), NULL);
        }
        t_leaf = now() - t0;
        posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);  /* timed phase reads from storage again */
    }
    uint64_t n = nreq ? nreq : nb;
    uint64_t bad = 0;
    unsigned char md[32];
    double t0 = now();
    for (uint64_t k = 0; k < n; k++) {
        uint64_t i = rnd ? xs() % nb : k % nb;
        ssize_t r = pread(fd, buf, BS, (off_t)i * BS);
        if (r < BS) memset(buf + (r > 0 ? r : 0), 0, BS - (r > 0 ? r : 0));
        if (verify) {
            unsigned int l; EVP_Digest(buf, BS, md, &l, EVP_sha256(), NULL);
            if (memcmp(md, leaf + i * 32, 32)) bad++;
        }
    }
    double dt = now() - t0;
    printf("{\"file\":\"%s\",\"mode\":\"%s\",\"verify\":%d,\"blocks\":%llu,\"seconds\":%.6f,"
           "\"mib_per_s\":%.2f,\"us_per_block\":%.3f,\"mismatch\":%llu,\"leaf_build_s\":%.4f,\"file_blocks\":%llu}\n",
           path, rnd ? "rand" : "seq", verify, (unsigned long long)n, dt, n * (double)BS / dt / 1048576.0,
           dt / n * 1e6, (unsigned long long)bad, t_leaf, (unsigned long long)nb);
    return 0;
}
