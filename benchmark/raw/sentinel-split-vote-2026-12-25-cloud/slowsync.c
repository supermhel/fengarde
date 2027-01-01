/* Test only: every fsync/fdatasync of the process takes 30 ms longer (a slow disk). x86-64, no libc needed. */
static long sc(long n, long a, long b) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b) : "rcx", "r11", "memory");
    return r;
}
static void wait30(void) { long t[2] = {0, 30000000L}; sc(35, (long)t, 0); }
int fsync(int fd) { wait30(); return sc(74, fd, 0) < 0 ? -1 : 0; }
int fdatasync(int fd) { wait30(); return sc(75, fd, 0) < 0 ? -1 : 0; }
