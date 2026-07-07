#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <sys/user.h>
#include <sys/uio.h>
#include <linux/ptrace.h>
#include <linux/elf.h>
#include <asm/unistd.h>
#include <elf.h>

#define PAGE_SIZE 4096
#define REMOTE_MMAP_SIZE (PAGE_SIZE * 4)

#define REMOTE_DLOPEN_OFFSET    0x000
#define REMOTE_DLSYM_OFFSET     0x008
#define REMOTE_SO_PATH_OFFSET   0x100
#define REMOTE_SYM_NAME_OFFSET  0x200
#define REMOTE_CODE_OFFSET      0x300

static int g_pid = -1;
static int g_mem_fd = -1;

static void log_info(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "[+] ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
}

static void log_error(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "[-] ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, " (%s)\n", strerror(errno));
    va_end(ap);
}

static int get_regs(int pid, struct user_pt_regs *regs)
{
    struct iovec iov = { regs, sizeof(*regs) };
    if (ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &iov) != 0) {
        log_error("PTRACE_GETREGSET");
        return -1;
    }
    return 0;
}

static int set_regs(int pid, const struct user_pt_regs *regs)
{
    struct iovec iov = { (void *)regs, sizeof(*regs) };
    if (ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRSTATUS, &iov) != 0) {
        log_error("PTRACE_SETREGSET");
        return -1;
    }
    return 0;
}

static int read_proc_maps_line(int pid, const char *substr, uint64_t *base, char *path, size_t path_size)
{
    char filename[64];
    snprintf(filename, sizeof(filename), "/proc/%d/maps", pid);
    FILE *fp = fopen(filename, "r");
    if (!fp) return -1;

    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        char perms[5];
        unsigned long long start, end, off;
        int dev_maj, dev_min, inode;
        char pathname[256] = {0};
        int n = sscanf(line, "%llx-%llx %4s %llx %x:%x %d %255[^\n]",
                       &start, &end, perms, &off, &dev_maj, &dev_min, &inode, pathname);
        if (n < 7) continue;
        char *p = pathname;
        while (*p == ' ') p++;
        if (path) strncpy(path, p, path_size - 1);
        if (substr == NULL) {
            *base = start;
            fclose(fp);
            return 0;
        }
        if (strstr(p, substr)) {
            *base = start;
            fclose(fp);
            return 0;
        }
    }
    fclose(fp);
    return -1;
}

static int read_proc_mem(int pid, uint64_t addr, void *buf, size_t len)
{
    if (g_mem_fd < 0) {
        char filename[64];
        snprintf(filename, sizeof(filename), "/proc/%d/mem", pid);
        g_mem_fd = open(filename, O_RDWR);
        if (g_mem_fd < 0) return -1;
    }
    ssize_t n = pread(g_mem_fd, buf, len, (off_t)addr);
    return (n == (ssize_t)len) ? 0 : -1;
}

static int write_proc_mem(int pid, uint64_t addr, const void *buf, size_t len)
{
    if (g_mem_fd < 0) {
        char filename[64];
        snprintf(filename, sizeof(filename), "/proc/%d/mem", pid);
        g_mem_fd = open(filename, O_RDWR);
        if (g_mem_fd < 0) return -1;
    }
    ssize_t n = pwrite(g_mem_fd, buf, len, (off_t)addr);
    return (n == (ssize_t)len) ? 0 : -1;
}

static int read_file(const char *path, uint8_t **out_data, size_t *out_size)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    off_t size = lseek(fd, 0, SEEK_END);
    lseek(fd, 0, SEEK_SET);
    if (size <= 0) { close(fd); return -1; }
    uint8_t *data = malloc(size);
    if (!data) { close(fd); return -1; }
    ssize_t n = read(fd, data, size);
    close(fd);
    if (n != size) { free(data); return -1; }
    *out_data = data;
    *out_size = size;
    return 0;
}

static uint64_t elf_lookup_symbol(const uint8_t *elf, size_t elf_size, const char *name)
{
    if (elf_size < sizeof(Elf64_Ehdr)) return 0;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)elf;
    const Elf64_Shdr *shdrs = (const Elf64_Shdr *)(elf + eh->e_shoff);
    const char *shstrtab = (const char *)(elf + shdrs[eh->e_shstrndx].sh_offset);

    const char *strtabs[2] = {NULL, NULL};
    const Elf64_Sym *symtabs[2] = {NULL, NULL};
    size_t sym_counts[2] = {0, 0};

    for (int i = 0; i < eh->e_shnum; i++) {
        const Elf64_Shdr *sh = &shdrs[i];
        const char *shname = shstrtab + sh->sh_name;
        if (sh->sh_type == SHT_DYNSYM) {
            strtabs[0] = (const char *)(elf + shdrs[sh->sh_link].sh_offset);
            symtabs[0] = (const Elf64_Sym *)(elf + sh->sh_offset);
            sym_counts[0] = sh->sh_size / sizeof(Elf64_Sym);
        } else if (sh->sh_type == SHT_SYMTAB) {
            strtabs[1] = (const char *)(elf + shdrs[sh->sh_link].sh_offset);
            symtabs[1] = (const Elf64_Sym *)(elf + sh->sh_offset);
            sym_counts[1] = sh->sh_size / sizeof(Elf64_Sym);
        }
    }

    for (int t = 0; t < 2; t++) {
        if (!symtabs[t] || !strtabs[t]) continue;
        for (size_t i = 0; i < sym_counts[t]; i++) {
            const char *symname = strtabs[t] + symtabs[t][i].st_name;
            if (strcmp(symname, name) == 0) {
                return symtabs[t][i].st_value;
            }
        }
    }
    return 0;
}

static uint64_t find_remote_dlopen_dlsym(int pid, const char **out_module_path)
{
    char path[256];
    uint64_t base = 0;

    // Try modern Android linker paths
    const char *linker_hints[] = {
        "/apex/com.android.runtime/bin/linker64",
        "/system/bin/linker64",
        "/system/bin/linker",
        NULL
    };

    for (int i = 0; linker_hints[i]; i++) {
        if (read_proc_maps_line(pid, linker_hints[i], &base, path, sizeof(path)) == 0) {
            break;
        }
    }
    if (base == 0) {
        log_error("cannot find linker in pid %d", pid);
        return 0;
    }

    char *p = path;
    while (*p == ' ') p++;
    if (out_module_path) *out_module_path = strdup(p);

    uint8_t *elf = NULL;
    size_t elf_size = 0;
    if (read_file(p, &elf, &elf_size) != 0) {
        log_error("cannot read linker %s", p);
        return 0;
    }

    uint64_t dlopen_off = elf_lookup_symbol(elf, elf_size, "__dl_dlopen");
    if (dlopen_off == 0)
        dlopen_off = elf_lookup_symbol(elf, elf_size, "dlopen");

    uint64_t dlsym_off = elf_lookup_symbol(elf, elf_size, "__dl_dlsym");
    if (dlsym_off == 0)
        dlsym_off = elf_lookup_symbol(elf, elf_size, "dlsym");

    free(elf);

    if (dlopen_off == 0 || dlsym_off == 0) {
        log_error("cannot resolve __dl_dlopen/__dl_dlsym in %s", p);
        return 0;
    }

    // Pack two offsets into one return? We'll set global statics.
    return base;
}

static int find_vdso_svc(int pid, uint64_t *out_svc_addr)
{
    uint64_t vdso_base = 0, vdso_end = 0;
    char filename[64];
    snprintf(filename, sizeof(filename), "/proc/%d/maps", pid);
    FILE *fp = fopen(filename, "r");
    if (!fp) return -1;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, "[vdso]")) {
            unsigned long long start, end;
            sscanf(line, "%llx-%llx", &start, &end);
            vdso_base = start;
            vdso_end = end;
            break;
        }
    }
    fclose(fp);

    if (vdso_base == 0 || vdso_end <= vdso_base) return -1;

    size_t len = vdso_end - vdso_base;
    uint8_t *buf = malloc(len);
    if (!buf) return -1;
    if (read_proc_mem(pid, vdso_base, buf, len) != 0) {
        free(buf);
        return -1;
    }

    // Look for svc #0 instruction: 0xd4000001 (svc #0)
    // Also accept 0xd4000000
    for (size_t i = 0; i + 4 <= len; i += 4) {
        uint32_t insn;
        memcpy(&insn, buf + i, 4);
        if (insn == 0xd4000001 || insn == 0xd4000000) {
            *out_svc_addr = vdso_base + i;
            free(buf);
            return 0;
        }
    }
    free(buf);
    return -1;
}

static int do_remote_syscall(int pid, uint64_t svc_addr, uint64_t x0, uint64_t x1,
                              uint64_t x2, uint64_t x3, uint64_t x4, uint64_t x5,
                              uint64_t syscall_no, uint64_t *out_result)
{
    struct user_pt_regs regs, saved_regs;
    if (get_regs(pid, &saved_regs) != 0) return -1;

    memcpy(&regs, &saved_regs, sizeof(regs));
    regs.regs[0] = x0;
    regs.regs[1] = x1;
    regs.regs[2] = x2;
    regs.regs[3] = x3;
    regs.regs[4] = x4;
    regs.regs[5] = x5;
    regs.regs[8] = syscall_no;
    regs.pc = svc_addr;

    if (set_regs(pid, &regs) != 0) return -1;

    int status;
    if (ptrace(PTRACE_SYSCALL, pid, NULL, NULL) != 0) {
        log_error("PTRACE_SYSCALL entry");
        return -1;
    }
    if (waitpid(pid, &status, 0) < 0) {
        log_error("waitpid entry");
        return -1;
    }

    if (ptrace(PTRACE_SYSCALL, pid, NULL, NULL) != 0) {
        log_error("PTRACE_SYSCALL exit");
        return -1;
    }
    if (waitpid(pid, &status, 0) < 0) {
        log_error("waitpid exit");
        return -1;
    }

    if (get_regs(pid, &regs) != 0) return -1;

    *out_result = regs.regs[0];

    if (set_regs(pid, &saved_regs) != 0) return -1;
    return 0;
}

static int remote_mmap(int pid, uint64_t svc_addr, uint64_t *out_addr)
{
    uint64_t addr = 0;
    int r = do_remote_syscall(pid, svc_addr,
                               0, REMOTE_MMAP_SIZE,
                               PROT_READ | PROT_WRITE | PROT_EXEC,
                               MAP_PRIVATE | MAP_ANONYMOUS,
                               (uint64_t)-1, 0,
                               __NR_mmap, &addr);
    if (r != 0) return -1;
    if (addr == 0 || (int64_t)addr < 0) {
        log_error("remote mmap failed: 0x%lx", addr);
        return -1;
    }
    *out_addr = addr;
    log_info("remote mmap = 0x%lx", addr);
    return 0;
}

static uint32_t arm64_movz(int reg, uint16_t imm, int shift)
{
    // movz xN, #imm, lsl #shift: 0xd2800000 | (shift << 21) | (imm << 5) | reg
    return 0xd2800000 | ((shift & 3) << 21) | ((imm & 0xffff) << 5) | (reg & 0x1f);
}

static uint32_t arm64_movk_inst(int reg, uint16_t imm, int shift)
{
    // movk xN, #imm, lsl #shift: 0xf2800000 | (shift << 21) | (imm << 5) | reg
    return 0xf2800000 | ((shift & 3) << 21) | ((imm & 0xffff) << 5) | (reg & 0x1f);
}

static void emit_load_imm(uint32_t *code, int *off, int reg, uint64_t val)
{
    code[(*off)++] = arm64_movz(reg, val & 0xffff, 0);
    if (val > 0xffff) code[(*off)++] = arm64_movk_inst(reg, (val >> 16) & 0xffff, 1);
    if (val > 0xffffffff) code[(*off)++] = arm64_movk_inst(reg, (val >> 32) & 0xffff, 2);
    if (val > 0xffffffffffff) code[(*off)++] = arm64_movk_inst(reg, (val >> 48) & 0xffff, 3);
}

static int build_init_shellcode(uint8_t *remote_base, uint64_t remote_addr,
                                 uint64_t dlopen_addr, uint64_t dlsym_addr,
                                 const char *so_path, const char *sym_name)
{
    uint8_t buf[REMOTE_MMAP_SIZE];
    memset(buf, 0, sizeof(buf));

    // Data area at remote_addr + 0
    uint64_t *p64 = (uint64_t *)buf;
    p64[0] = dlopen_addr;
    p64[1] = dlsym_addr;

    strcpy((char *)buf + REMOTE_SO_PATH_OFFSET, so_path);
    strcpy((char *)buf + REMOTE_SYM_NAME_OFFSET, sym_name);

    uint32_t *code = (uint32_t *)(buf + REMOTE_CODE_OFFSET);
    int off = 0;

    // x9 = remote_addr
    emit_load_imm(code, &off, 9, remote_addr);

    // dlopen(so_path, RTLD_NOW)
    emit_load_imm(code, &off, 0, remote_addr + REMOTE_SO_PATH_OFFSET);
    code[off++] = 0xd2800041; // mov x1, #2 (RTLD_NOW)
    code[off++] = 0xf940012a; // ldr x10, [x9, #0]  (dlopen_addr)
    code[off++] = 0xd63f0140; // blr x10

    // dlsym(handle, sym_name)
    // x0 already handle
    emit_load_imm(code, &off, 1, remote_addr + REMOTE_SYM_NAME_OFFSET);
    code[off++] = 0xf940052a; // ldr x10, [x9, #8]  (dlsym_addr)
    code[off++] = 0xd63f0140; // blr x10

    // call init function (x0 = init addr)
    code[off++] = 0xd63f0000; // blr x0

    // trap back
    code[off++] = 0xd4200000; // brk #0

    return write_proc_mem(g_pid, remote_addr, buf, REMOTE_MMAP_SIZE);
}

static int inject_so(int pid, const char *so_path, const char *sym_name)
{
    g_pid = pid;

    log_info("attaching to pid %d", pid);
    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) != 0) {
        log_error("PTRACE_ATTACH");
        return -1;
    }
    int status;
    if (waitpid(pid, &status, 0) < 0) {
        log_error("waitpid after attach");
        return -1;
    }
    log_info("attached");

    struct user_pt_regs saved_regs;
    if (get_regs(pid, &saved_regs) != 0) {
        log_error("PTRACE_GETREGS");
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return -1;
    }

    uint64_t svc_addr = 0;
    if (find_vdso_svc(pid, &svc_addr) != 0) {
        log_error("cannot find vdso svc #0");
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return -1;
    }
    log_info("vdso svc #0 at 0x%lx", svc_addr);

    uint64_t linker_base = find_remote_dlopen_dlsym(pid, NULL);
    if (linker_base == 0) {
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return -1;
    }
    log_info("linker base = 0x%lx", linker_base);

    // Need actual dlopen/dlsym absolute addresses. We will resolve by reading linker on disk.
    // Re-find linker path and parse symbol offsets.
    char path[256];
    uint64_t base = 0;
    const char *linker_hints[] = {
        "/apex/com.android.runtime/bin/linker64",
        "/system/bin/linker64",
        "/system/bin/linker",
        NULL
    };
    for (int i = 0; linker_hints[i]; i++) {
        if (read_proc_maps_line(pid, linker_hints[i], &base, path, sizeof(path)) == 0) break;
    }
    char *p = path;
    while (*p == ' ') p++;
    uint8_t *elf = NULL;
    size_t elf_size = 0;
    read_file(p, &elf, &elf_size);
    uint64_t dlopen_off = elf_lookup_symbol(elf, elf_size, "__dl_dlopen");
    if (!dlopen_off) dlopen_off = elf_lookup_symbol(elf, elf_size, "dlopen");
    uint64_t dlsym_off = elf_lookup_symbol(elf, elf_size, "__dl_dlsym");
    if (!dlsym_off) dlsym_off = elf_lookup_symbol(elf, elf_size, "dlsym");
    free(elf);

    uint64_t dlopen_addr = base + dlopen_off;
    uint64_t dlsym_addr = base + dlsym_off;
    log_info("__dl_dlopen = 0x%lx", dlopen_addr);
    log_info("__dl_dlsym = 0x%lx", dlsym_addr);

    uint64_t remote_addr = 0;
    if (remote_mmap(pid, svc_addr, &remote_addr) != 0) {
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return -1;
    }

    if (build_init_shellcode(NULL, remote_addr, dlopen_addr, dlsym_addr, so_path, sym_name) != 0) {
        log_error("build_init_shellcode");
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return -1;
    }

    // Set PC to shellcode and run until brk
    struct user_pt_regs regs;
    memcpy(&regs, &saved_regs, sizeof(regs));
    regs.pc = remote_addr + REMOTE_CODE_OFFSET;
    if (set_regs(pid, &regs) != 0) {
        log_error("PTRACE_SETREGS shellcode");
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return -1;
    }

    log_info("running init shellcode...");
    if (ptrace(PTRACE_CONT, pid, NULL, NULL) != 0) {
        log_error("PTRACE_CONT");
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return -1;
    }
    if (waitpid(pid, &status, 0) < 0) {
        log_error("waitpid shellcode");
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return -1;
    }
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) {
        log_error("shellcode did not stop with SIGTRAP, status=%d", status);
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return -1;
    }
    log_info("init shellcode returned");

    if (set_regs(pid, &saved_regs) != 0) {
        log_error("restore regs");
    }

    if (ptrace(PTRACE_DETACH, pid, NULL, NULL) != 0) {
        log_error("PTRACE_DETACH");
        return -1;
    }
    log_info("detached, agent is running");
    return 0;
}

int main(int argc, char *argv[])
{
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <pid> <so_path> <symbol_name>\n", argv[0]);
        return 1;
    }

    int pid = atoi(argv[1]);
    const char *so_path = argv[2];
    const char *sym_name = argv[3];

    if (inject_so(pid, so_path, sym_name) != 0) {
        return 1;
    }
    return 0;
}
