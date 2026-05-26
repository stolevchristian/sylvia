# syscall_ios.py  –  iOS AArch64 Syscall Analyzer  ·  IDA Pro 9.x
# Scans the binary for SVC #0x80 patterns, resolves syscall numbers
# from the X16 register, and presents results in a rich dockable UI.

import idaapi, ida_bytes, ida_funcs, ida_name, idc, ida_kernwin
import json, re, html as _html
from collections import defaultdict

try:
    # IDA 9+ ships PySide6 — prefer it; QShortcut lives in QtGui there
    from PySide6 import QtWidgets, QtCore, QtGui
    from PySide6.QtCore import Qt, QThread, Signal
    from PySide6.QtGui import QColor, QFont, QBrush, QCursor, QShortcut, QKeySequence
except ImportError:
    # Older IDA with PyQt5 shim fallback
    from PyQt5 import QtWidgets, QtCore, QtGui
    from PyQt5.QtCore import Qt, QThread, pyqtSignal as Signal
    from PyQt5.QtGui import QColor, QFont, QBrush, QCursor, QKeySequence
    try:
        from PyQt5.QtWidgets import QShortcut
    except ImportError:
        from PyQt5.QtGui import QShortcut

# ════════════════════════════════════════════════════════════════════════
#  Config
# ════════════════════════════════════════════════════════════════════════
SVC_BYTES = b'\x01\x10\x00\xd4'

# ════════════════════════════════════════════════════════════════════════
#  Syscall Map  (iOS / macOS aarch64 BSD)
# ════════════════════════════════════════════════════════════════════════
IOS_SYSCALLS = {
    0: "syscall", 1: "exit", 2: "fork", 3: "read", 4: "write",
    5: "open", 6: "close", 7: "wait4", 9: "link", 10: "unlink",
    12: "chdir", 13: "fchdir", 14: "mknod", 15: "chmod", 16: "chown",
    18: "getfsstat", 20: "getpid", 23: "setuid", 24: "getuid",
    25: "geteuid", 26: "ptrace", 27: "recvmsg", 28: "sendmsg",
    29: "recvfrom", 30: "accept", 31: "getpeername", 32: "getsockname",
    33: "access", 34: "chflags", 35: "fchflags", 36: "sync", 37: "kill",
    38: "crossarch_trap", 39: "getppid", 41: "dup", 42: "pipe",
    43: "getegid", 46: "sigaction", 47: "getgid", 48: "sigprocmask",
    49: "getlogin", 50: "setlogin", 51: "acct", 52: "sigpending",
    53: "sigaltstack", 54: "ioctl", 55: "reboot", 56: "revoke",
    57: "symlink", 58: "readlink", 59: "execve", 60: "umask",
    61: "chroot", 65: "msync", 66: "vfork", 67: "oslog_coproc_reg",
    68: "oslog_coproc", 73: "munmap", 74: "mprotect", 75: "madvise",
    78: "mincore", 79: "getgroups", 80: "setgroups", 81: "getpgrp",
    82: "setpgid", 83: "setitimer", 85: "swapon", 86: "getitimer",
    89: "getdtablesize", 90: "dup2", 92: "fcntl", 93: "select",
    95: "fsync", 96: "setpriority", 97: "socket", 98: "connect",
    100: "getpriority", 104: "bind", 105: "setsockopt", 106: "listen",
    111: "sigsuspend", 116: "gettimeofday", 117: "getrusage",
    118: "getsockopt", 120: "readv", 121: "writev", 122: "settimeofday",
    123: "fchown", 124: "fchmod", 126: "setreuid", 127: "setregid",
    128: "rename", 131: "flock", 132: "mkfifo", 133: "sendto",
    134: "shutdown", 135: "socketpair", 136: "mkdir", 137: "rmdir",
    138: "utimes", 139: "futimes", 140: "adjtime", 142: "gethostuuid",
    147: "setsid", 151: "getpgid", 152: "setprivexec", 153: "pread",
    154: "pwrite", 155: "nfssvc", 157: "statfs", 158: "fstatfs",
    159: "unmount", 161: "getfh", 164: "funmount", 165: "quotactl",
    167: "mount", 169: "csops", 170: "csops_audittoken", 173: "waitid",
    177: "kdebug_typefilter", 178: "kdebug_trace_string",
    179: "kdebug_trace64", 180: "kdebug_trace", 181: "setgid",
    182: "setegid", 183: "seteuid", 184: "sigreturn",
    185: "panic_with_data", 186: "thread_selfcounts", 187: "fdatasync",
    188: "stat", 189: "fstat", 190: "lstat", 191: "pathconf",
    192: "fpathconf", 194: "getrlimit", 195: "setrlimit",
    196: "getdirentries", 197: "mmap", 199: "lseek", 200: "truncate",
    201: "ftruncate", 202: "sysctl", 203: "mlock", 204: "munlock",
    205: "undelete", 216: "open_dprotected_np", 217: "fsgetpath_ext",
    218: "openat_dprotected_np", 220: "getattrlist", 221: "setattrlist",
    222: "getdirentriesattr", 223: "exchangedata", 225: "searchfs",
    226: "delete", 227: "copyfile", 228: "fgetattrlist",
    229: "fsetattrlist", 230: "poll", 234: "getxattr", 235: "fgetxattr",
    236: "setxattr", 237: "fsetxattr", 238: "removexattr",
    239: "fremovexattr", 240: "listxattr", 241: "flistxattr",
    242: "fsctl", 243: "initgroups", 244: "posix_spawn", 245: "ffsctl",
    248: "fhopen", 250: "minherit", 251: "semsys", 252: "msgsys",
    253: "shmsys", 254: "semctl", 255: "semget", 256: "semop",
    258: "msgctl", 259: "msgget", 260: "msgsnd", 261: "msgrcv",
    262: "shmat", 263: "shmctl", 264: "shmdt", 265: "shmget",
    266: "shm_open", 267: "shm_unlink", 268: "sem_open",
    269: "sem_close", 270: "sem_unlink", 271: "sem_wait",
    272: "sem_trywait", 273: "sem_post", 274: "sysctlbyname",
    277: "open_extended", 278: "umask_extended", 279: "stat_extended",
    280: "lstat_extended", 281: "fstat_extended", 282: "chmod_extended",
    283: "fchmod_extended", 284: "access_extended", 285: "settid",
    286: "gettid", 287: "setsgroups", 288: "getsgroups",
    289: "setwgroups", 290: "getwgroups", 291: "mkfifo_extended",
    292: "mkdir_extended", 293: "identitysvc",
    294: "shared_region_check_np", 296: "vm_pressure_monitor",
    297: "psynch_rw_longrdlock", 298: "psynch_rw_yieldwrlock",
    299: "psynch_rw_downgrade", 300: "psynch_rw_upgrade",
    301: "psynch_mutexwait", 302: "psynch_mutexdrop",
    303: "psynch_cvbroad", 304: "psynch_cvsignal", 305: "psynch_cvwait",
    306: "psynch_rw_rdlock", 307: "psynch_rw_wrlock",
    308: "psynch_rw_unlock", 309: "psynch_rw_unlock2", 310: "getsid",
    311: "settid_with_pid", 312: "psynch_cvclrprepost",
    313: "aio_fsync", 314: "aio_return", 315: "aio_suspend",
    316: "aio_cancel", 317: "aio_error", 318: "aio_read",
    319: "aio_write", 320: "lio_listio", 322: "iopolicysys",
    323: "process_policy", 324: "mlockall", 325: "munlockall",
    327: "issetugid", 328: "__pthread_kill", 329: "__pthread_sigmask",
    330: "__sigwait", 331: "__disable_threadsignal",
    332: "__pthread_markcancel", 333: "__pthread_canceled",
    334: "__semwait_signal", 336: "proc_info", 337: "sendfile",
    338: "stat64", 339: "fstat64", 340: "lstat64",
    341: "stat64_extended", 342: "lstat64_extended",
    343: "fstat64_extended", 344: "getdirentries64", 345: "statfs64",
    346: "fstatfs64", 347: "getfsstat64", 348: "__pthread_chdir",
    349: "__pthread_fchdir", 350: "audit", 351: "auditon",
    353: "getauid", 354: "setauid", 357: "getaudit_addr",
    358: "setaudit_addr", 359: "auditctl", 360: "bsdthread_create",
    361: "bsdthread_terminate", 362: "kqueue", 363: "kevent",
    364: "lchown", 366: "bsdthread_register", 367: "workq_open",
    368: "workq_kernreturn", 369: "kevent64", 372: "thread_selfid",
    373: "ledger", 374: "kevent_qos", 375: "kevent_id",
    380: "__mac_execve", 381: "__mac_syscall", 382: "__mac_get_file",
    383: "__mac_set_file", 384: "__mac_get_link", 385: "__mac_set_link",
    386: "__mac_get_proc", 387: "__mac_set_proc", 388: "__mac_get_fd",
    389: "__mac_set_fd", 390: "__mac_get_pid", 394: "pselect",
    395: "pselect_nocancel", 396: "read_nocancel",
    397: "write_nocancel", 398: "open_nocancel", 399: "close_nocancel",
    400: "wait4_nocancel", 401: "recvmsg_nocancel",
    402: "sendmsg_nocancel", 403: "recvfrom_nocancel",
    404: "accept_nocancel", 405: "msync_nocancel",
    406: "fcntl_nocancel", 407: "select_nocancel",
    408: "fsync_nocancel", 409: "connect_nocancel",
    410: "sigsuspend_nocancel", 411: "readv_nocancel",
    412: "writev_nocancel", 413: "sendto_nocancel",
    414: "pread_nocancel", 415: "pwrite_nocancel",
    416: "waitid_nocancel", 417: "poll_nocancel",
    418: "msgsnd_nocancel", 419: "msgrcv_nocancel",
    420: "sem_wait_nocancel", 421: "aio_suspend_nocancel",
    422: "__sigwait_nocancel", 423: "__semwait_signal_nocancel",
    424: "__mac_mount", 425: "__mac_get_mount", 426: "__mac_getfsstat",
    427: "fsgetpath", 428: "audit_session_self",
    429: "audit_session_join", 430: "fileport_makeport",
    431: "fileport_makefd", 432: "audit_session_port",
    433: "pid_suspend", 434: "pid_resume", 435: "pid_hibernate",
    436: "pid_shutdown_sockets", 439: "kas_info",
    440: "memorystatus_control", 441: "guarded_open_np",
    442: "guarded_close_np", 443: "guarded_kqueue_np",
    444: "change_fdguard_np", 445: "usrctl",
    446: "proc_rlimit_control", 447: "connectx", 448: "disconnectx",
    449: "peeloff", 450: "socket_delegate", 451: "telemetry",
    452: "proc_uuid_policy", 453: "memorystatus_get_level",
    454: "system_override", 455: "vfs_purge", 456: "sfi_ctl",
    457: "sfi_pidctl", 458: "coalition", 459: "coalition_info",
    460: "necp_match_policy", 461: "getattrlistbulk",
    462: "clonefileat", 463: "openat", 464: "openat_nocancel",
    465: "renameat", 466: "faccessat", 467: "fchmodat",
    468: "fchownat", 469: "fstatat", 470: "fstatat64", 471: "linkat",
    472: "unlinkat", 473: "readlinkat", 474: "symlinkat",
    475: "mkdirat", 476: "getattrlistat", 477: "proc_trace_log",
    478: "bsdthread_ctl", 479: "openbyid_np", 480: "recvmsg_x",
    481: "sendmsg_x", 482: "thread_selfusage", 483: "csrctl",
    484: "guarded_open_dprotected_np", 485: "guarded_write_np",
    486: "guarded_pwrite_np", 487: "guarded_writev_np",
    488: "renameatx_np", 489: "mremap_encrypted",
    490: "netagent_trigger", 491: "stack_snapshot_with_config",
    492: "microstackshot", 493: "grab_pgo_data", 494: "persona",
    496: "mach_eventlink_signal", 497: "mach_eventlink_wait_until",
    498: "mach_eventlink_signal_wait_until", 499: "work_interval_ctl",
    500: "getentropy", 501: "necp_open", 502: "necp_client_action",
    503: "__nexus_open", 504: "__nexus_register",
    505: "__nexus_deregister", 506: "__nexus_create",
    507: "__nexus_destroy", 508: "__nexus_get_opt",
    509: "__nexus_set_opt", 510: "__channel_open",
    511: "__channel_get_info", 512: "__channel_sync",
    513: "__channel_get_opt", 514: "__channel_set_opt",
    515: "ulock_wait", 516: "ulock_wake", 517: "fclonefileat",
    518: "fs_snapshot", 520: "terminate_with_payload",
    521: "abort_with_payload", 522: "necp_session_open",
    523: "necp_session_action", 524: "setattrlistat",
    525: "net_qos_guideline", 526: "fmount", 527: "ntp_adjtime",
    528: "ntp_gettime", 529: "os_fault_with_payload",
    530: "kqueue_workloop_ctl", 531: "__mach_bridge_remote_time",
    532: "coalition_ledger", 533: "log_data",
    534: "memorystatus_available_memory",
    535: "objc_bp_assist_cfg_np",
    536: "shared_region_map_and_slide_2_np", 537: "pivot_root",
    538: "task_inspect_for_pid", 539: "task_read_for_pid",
    540: "preadv", 541: "pwritev", 542: "preadv_nocancel",
    543: "pwritev_nocancel", 544: "ulock_wait2",
    545: "proc_info_extended_id", 546: "tracker_action",
    547: "debug_syscall_reject", 548: "debug_syscall_reject_config",
    549: "graftdmg", 550: "map_with_linking_np", 551: "freadlink",
    552: "record_system_event", 553: "mkfifoat", 554: "mknodat",
    555: "ungraftdmg", 556: "coalition_policy_set",
}

# ════════════════════════════════════════════════════════════════════════
#  Categories  (Catppuccin Mocha palette)
# ════════════════════════════════════════════════════════════════════════
_CAT_RULES = [
    ("File I/O",  ["read","write","open","close","stat","mkdir","rmdir","unlink",
                   "link","rename","chmod","chown","truncate","seek","fcntl","ioctl",
                   "fsync","xattr","readlink","symlink","access","pipe","dup","mknod",
                   "mkfifo","statfs","mount","chdir","chroot","fsget","fsctl",
                   "copyfile","exchangedata","searchfs","getattrlist","setattrlist",
                   "freadlink","fsnapshot","dirent","pathconf","fpathconf","revoke",
                   "getdirentriesattr","getdirentries","fhopen","getfh","quotactl",
                   "funmount","unmount","nfssvc","utimes","futimes","flock","delete",
                   "undelete","exchangedata","openbyid","clonefileat","fclonefileat",
                   "getattrlistbulk","renameat","linkat","unlinkat","mkdirat",
                   "readlinkat","symlinkat","fstatat","faccessat","fchmodat",
                   "fchownat","openat","setattrlistat","getattrlistat","fs_snapshot",
                   "graftdmg","ungraftdmg","fmount","mknodat","mkfifoat","freadlink",
                   "record_system_event","openbyid_np","renameatx"]),
    ("Network",   ["socket","connect","bind","listen","accept","recv","send",
                   "getpeername","getsockname","setsockopt","getsockopt","shutdown",
                   "socketpair","poll","select","kevent","kqueue","necp","netagent",
                   "net_","connectx","disconnectx","peeloff","sendfile","recvmsg",
                   "sendmsg","recvfrom","sendto","recvmsg_x","sendmsg_x",
                   "kqueue_workloop","socket_delegate"]),
    ("Memory",    ["mmap","munmap","mprotect","madvise","mlock","munlock","mlockall",
                   "munlockall","msync","mincore","minherit","mremap","shm_",
                   "memorystatus","vm_pressure","map_with","shared_region",
                   "pivot_root"]),
    ("Process",   ["fork","vfork","exec","exit","wait","kill","sigaction",
                   "sigprocmask","sigpending","sigaltstack","sigreturn","sigsuspend",
                   "sigwait","ptrace","getpid","getppid","setpgid","getpgrp","setsid",
                   "getpgid","getsid","proc_","pid_","persona","posix_spawn","csops",
                   "task_","abort_","terminate_","getlogin","setlogin","acct","setuid",
                   "getuid","geteuid","setgid","getgid","getegid","setegid","seteuid",
                   "setreuid","setregid","setgroups","getgroups","reboot","umask",
                   "chflags","fchflags","issetugid","rlimit","crossarch","settid",
                   "gettid","getpriority","setpriority","setprivexec","panic_with",
                   "os_fault","log_data","system_override","vfs_purge"]),
    ("Threading", ["pthread","bsdthread","thread_","workq","ulock","psynch",
                   "work_interval"]),
    ("IPC",       ["sem_","semop","semget","semctl","semsys","msg","msgsys","shmat",
                   "shmdt","shmget","shmctl","shmsys","mach_","nexus","channel_",
                   "mach_bridge","eventlink","fileport","audit_session","guarded"]),
    ("Security",  ["mac_","audit","kas_info","csrctl","stack_snapshot",
                   "microstackshot","kdebug","ledger","coalition","sfi_","getentropy",
                   "oslog","coproc","debug_syscall","grab_pgo","tracker_","csops",
                   "identitysvc","telemetry","proc_uuid","usrctl","process_policy",
                   "iopolicysys","objc_bp","task_inspect","task_read","csrctl"]),
    ("Time",      ["gettimeofday","settimeofday","adjtime","ntp_","getitimer",
                   "setitimer","gethostuuid"]),
]

CATEGORY_COLORS = {
    "File I/O":   "#4EC9B0",   # IDA type teal
    "Network":    "#569CD6",   # IDA keyword blue
    "Memory":     "#DCDCAA",   # IDA function-name yellow
    "Process":    "#CE9178",   # IDA string / literal orange
    "Threading":  "#9CDCFE",   # IDA variable light-blue
    "IPC":        "#C586C0",   # IDA enum / macro purple
    "Security":   "#F44747",   # IDA error / warning red
    "Time":       "#6A9955",   # IDA comment green
    "Misc":       "#858585",   # subdued gray
}

def categorize(name):
    n = name.lower()
    for cat, keywords in _CAT_RULES:
        if any(k in n for k in keywords):
            return cat
    return "Misc"

# ════════════════════════════════════════════════════════════════════════
#  Built-in short descriptions
# ════════════════════════════════════════════════════════════════════════
DESCRIPTIONS = {
    "read":          "Read data from a file descriptor into a buffer.",
    "write":         "Write data from a buffer to a file descriptor.",
    "open":          "Open or create a file, returning a file descriptor.",
    "close":         "Close an open file descriptor and release its resources.",
    "fork":          "Create a child process by duplicating the calling process.",
    "exit":          "Terminate the calling process with the given status code.",
    "execve":        "Execute a program, replacing the current process image.",
    "mmap":          "Map a file or anonymous memory into the process address space.",
    "munmap":        "Remove a memory mapping previously created by mmap.",
    "mprotect":      "Change the protection (read/write/exec) of a memory region.",
    "kill":          "Send a signal to a process or process group.",
    "ptrace":        "Process tracing and debugging interface used by debuggers.",
    "socket":        "Create a network or IPC communication endpoint.",
    "connect":       "Initiate a connection to a remote endpoint on a socket.",
    "bind":          "Assign a local address (IP/port or path) to a socket.",
    "listen":        "Mark a socket as passive and ready to accept connections.",
    "accept":        "Accept a pending incoming connection on a listening socket.",
    "recvmsg":       "Receive a message from a socket with ancillary data support.",
    "sendmsg":       "Send a message on a socket with ancillary data support.",
    "recvfrom":      "Receive data and the sender's address from a socket.",
    "sendto":        "Send data to a specific destination on a connectionless socket.",
    "stat":          "Get file status (size, permissions, timestamps) by path.",
    "fstat":         "Get file status using an open file descriptor.",
    "lstat":         "Get file status without following symbolic links.",
    "getpid":        "Return the process ID of the calling process.",
    "getppid":       "Return the parent process ID of the calling process.",
    "ioctl":         "Perform device- or file-specific control operations.",
    "fcntl":         "Manipulate file descriptor flags, file locks, and similar.",
    "sysctl":        "Read or write kernel state variables via MIB path.",
    "sysctlbyname":  "sysctl variant using a dotted name string instead of MIB array.",
    "madvise":       "Give the kernel hints about expected memory access patterns.",
    "msync":         "Flush changes in a mapped region back to underlying storage.",
    "select":        "Monitor file descriptors for I/O readiness (read/write/error).",
    "kqueue":        "Create a kernel event queue for scalable I/O event notification.",
    "kevent":        "Register interest in or retrieve pending events from a kqueue.",
    "kevent64":      "64-bit extended kevent with additional filter data fields.",
    "kevent_qos":    "QoS-aware kqueue event operations for work scheduling.",
    "kevent_id":     "Workloop-targeted kqueue event operations by ID.",
    "pread":         "Read from a file at a given offset without changing file position.",
    "pwrite":        "Write to a file at a given offset without changing file position.",
    "preadv":        "Scatter read from a file at an offset (vectored pread).",
    "pwritev":       "Gather write to a file at an offset (vectored pwrite).",
    "lseek":         "Reposition the read/write offset of an open file descriptor.",
    "dup":           "Duplicate a file descriptor, returning the lowest available fd.",
    "dup2":          "Duplicate a file descriptor to a specific target fd number.",
    "pipe":          "Create a unidirectional byte-stream channel between two fds.",
    "getrusage":     "Retrieve CPU and memory resource usage for a process/thread.",
    "getrlimit":     "Query the current soft/hard resource consumption limits.",
    "setrlimit":     "Set the soft/hard resource consumption limits for the process.",
    "sigaction":     "Examine or change the disposition and handler for a signal.",
    "sigprocmask":   "Examine or modify the set of blocked (masked) signals.",
    "sigreturn":     "Return from a signal handler — used internally by the kernel.",
    "mlock":         "Lock physical pages in memory to prevent them from being paged out.",
    "munlock":       "Unlock previously mlock'd pages, allowing the kernel to swap them.",
    "mlockall":      "Lock all current and future mapped pages in the process.",
    "munlockall":    "Unlock all locked pages in the process.",
    "posix_spawn":   "Efficiently create a process from a path without fork+exec overhead.",
    "access":        "Check whether the calling process can access a file by path.",
    "chdir":         "Change the working directory of the calling process.",
    "chroot":        "Change the root directory for the calling process (requires privilege).",
    "chmod":         "Set the file permission mode bits on a file by path.",
    "chown":         "Change the owner and group of a file by path.",
    "csops":         "Apple code-signing operations — query or change signing status.",
    "csops_audittoken": "Code-signing operations identified by an audit token.",
    "getentropy":    "Fill a buffer with cryptographically-secure random bytes.",
    "kas_info":      "Query kernel address space layout (KASLR slide information).",
    "gettimeofday":  "Get current wall-clock time as seconds + microseconds since epoch.",
    "settimeofday":  "Set the system wall-clock time (requires privilege).",
    "psynch_mutexwait":  "Wait on a pthread mutex — Darwin kernel-assisted fast path.",
    "psynch_mutexdrop":  "Release a pthread mutex via the Darwin kernel assist path.",
    "psynch_cvwait":     "Wait on a pthread condition variable via kernel assist.",
    "psynch_cvsignal":   "Signal one waiter on a pthread condition variable.",
    "psynch_cvbroad":    "Broadcast to all waiters on a pthread condition variable.",
    "psynch_cvclrprepost": "Clear prepost state on a Darwin condition variable.",
    "psynch_rw_rdlock":  "Acquire a pthread read-write lock for reading.",
    "psynch_rw_wrlock":  "Acquire a pthread read-write lock for writing.",
    "psynch_rw_unlock":  "Release a pthread read-write lock (read or write).",
    "bsdthread_create":  "Create a BSD thread (called internally by libpthread).",
    "bsdthread_terminate": "Terminate the calling BSD thread.",
    "bsdthread_register": "Register the userspace threading library with the kernel.",
    "bsdthread_ctl":     "Extended BSD thread control operations.",
    "workq_open":        "Open the kernel workqueue — Grand Central Dispatch support.",
    "workq_kernreturn":  "Return a workqueue thread to the kernel (GCD support).",
    "ulock_wait":        "Wait on a userspace lock value — Darwin futex-like primitive.",
    "ulock_wake":        "Wake threads waiting on a userspace lock address.",
    "ulock_wait2":       "Extended ulock_wait with deadline and flags options.",
    "proc_info":         "Query detailed information about processes (proc_pidinfo etc.).",
    "proc_info_extended_id": "proc_info variant using a 64-bit unique process identifier.",
    "shared_region_check_np": "Check for the presence of the dyld shared cache region.",
    "shared_region_map_and_slide_2_np": "Map and ASLR-slide the dyld shared cache.",
    "necp_open":         "Open a Network Extension Control Policy (NECP) session.",
    "necp_client_action": "Perform client-side NECP operations for network policy.",
    "necp_session_open": "Open an NECP policy configuration session (privileged).",
    "necp_session_action": "Configure network policy via an open NECP session.",
    "necp_match_policy": "Match a flow against the current NECP network policy.",
    "sendfile":          "Efficiently send a file over a socket with zero-copy I/O.",
    "memorystatus_control": "Jetsam/memory-pressure management — trigger process kills.",
    "memorystatus_get_level": "Query the current system memory pressure level.",
    "memorystatus_available_memory": "Query available physical memory from the kernel.",
    "abort_with_payload": "Abort the process and deliver a custom payload to crash reporter.",
    "terminate_with_payload": "Terminate a target process with a custom crash payload.",
    "os_fault_with_payload": "Trigger a kernel fault diagnostic with a custom payload.",
    "panic_with_data":   "Trigger a kernel panic with caller-supplied data (testing only).",
    "coalition":         "Manage process coalitions — resource accounting groups.",
    "coalition_info":    "Query detailed resource usage for a coalition.",
    "coalition_ledger":  "Access the resource ledger for a coalition.",
    "coalition_policy_set": "Set scheduling/resource policy for a coalition.",
    "ledger":            "Kernel resource ledger — read/write per-task counters.",
    "kdebug_trace":      "Write a 32-bit kdebug trace event (kernel performance tracing).",
    "kdebug_trace64":    "Write a 64-bit kdebug trace event.",
    "kdebug_trace_string": "Write a string-valued kdebug trace entry.",
    "kdebug_typefilter": "Manage the kdebug event type-filter bitmap.",
    "stack_snapshot_with_config": "Capture a process stack snapshot for Instruments.",
    "microstackshot":    "Lightweight sampling-based stack trace capture.",
    "openat":            "Open a file relative to a directory file descriptor.",
    "faccessat":         "Check file accessibility relative to a directory fd.",
    "fchmodat":          "Change file permissions relative to a directory fd.",
    "fchownat":          "Change file ownership relative to a directory fd.",
    "fstatat":           "Stat a path relative to a directory fd.",
    "fstatat64":         "64-bit stat relative to a directory fd.",
    "linkat":            "Create a hard link relative to directory file descriptors.",
    "unlinkat":          "Remove a file relative to a directory fd.",
    "readlinkat":        "Read a symbolic link target relative to a directory fd.",
    "symlinkat":         "Create a symbolic link relative to a directory fd.",
    "mkdirat":           "Create a directory relative to a directory fd.",
    "renameat":          "Rename a file relative to directory file descriptors.",
    "renameatx_np":      "Extended rename with flags (swap, no-replace) relative to dir fds.",
    "clonefileat":       "Clone a file using APFS copy-on-write relative to dir fds.",
    "fclonefileat":      "Clone a file from an fd to a target relative to a dir fd.",
    "getattrlistbulk":   "Read attributes of multiple directory entries in one call.",
    "fsgetpath":         "Resolve a filesystem object ID to its path.",
    "fsgetpath_ext":     "Extended fsgetpath with additional flags.",
    "mremap_encrypted":  "Remap pages with hardware encryption for Secure Enclave.",
    "pivot_root":        "Replace the root filesystem (container/sandbox operations).",
    "freadlink":         "Read a symbolic link target using a file descriptor.",
    "record_system_event": "Record a system event for diagnostics and analytics.",
    "guarded_open_np":   "Open a file with a guard value — faults if fd is misused.",
    "guarded_close_np":  "Close a guarded file descriptor.",
    "guarded_kqueue_np": "Create a guarded kqueue.",
    "change_fdguard_np": "Modify the guard value on a file descriptor.",
    "guarded_open_dprotected_np": "Open a data-protected file with a guard value.",
    "guarded_write_np":  "Write to a guarded file descriptor.",
    "guarded_pwrite_np": "Positional write to a guarded file descriptor.",
    "guarded_writev_np": "Scatter-gather write to a guarded file descriptor.",
    "netagent_trigger":  "Trigger an action on a registered network agent.",
    "pid_suspend":       "Freeze all threads in a process.",
    "pid_resume":        "Resume a previously suspended process.",
    "pid_hibernate":     "Hibernate a process for app state preservation (iOS).",
    "sfi_ctl":           "Scheduled Frame Interrupt control for power management.",
    "sfi_pidctl":        "Per-process SFI power management control.",
    "proc_rlimit_control": "Fine-grained per-process resource limit control.",
    "proc_trace_log":    "Log a tracing event associated with a process.",
    "proc_uuid_policy":  "Associate a UUID-based entitlement policy with a process.",
    "system_override":   "Apply a temporary system-level performance override.",
    "vfs_purge":         "Purge cached filesystem state from the kernel.",
    "usrctl":            "User-mode system control operations.",
    "telemetry":         "Deliver a telemetry sample event to the kernel.",
    "iopolicysys":       "Set or query I/O scheduling policy for a process or thread.",
    "process_policy":    "Apply a process-level policy (background, throttled, etc.).",
    "fs_snapshot":       "Create, delete, rename, or mount APFS filesystem snapshots.",
    "graftdmg":          "Attach (graft) a disk image into the filesystem namespace.",
    "ungraftdmg":        "Detach a previously grafted disk image.",
    "map_with_linking_np": "Memory-map a file with dynamic-linking support.",
    "open_dprotected_np": "Open a file with a data-protection class for encryption.",
    "openat_dprotected_np": "openat variant with a data-protection class.",
    "kqueue_workloop_ctl": "Control workloop-based kqueue processing for GCD.",
    "__mach_bridge_remote_time": "Bridge Mach absolute time to a remote system's clock.",
    "mach_eventlink_signal": "Signal a Mach eventlink (low-latency event primitive).",
    "mach_eventlink_wait_until": "Wait on a Mach eventlink until a deadline.",
    "mach_eventlink_signal_wait_until": "Atomically signal one eventlink and wait on another.",
    "work_interval_ctl": "Manage work intervals for real-time scheduling hints.",
    "thread_selfcounts": "Read per-thread hardware performance counters.",
    "thread_selfusage":  "Read the calling thread's accumulated CPU usage.",
    "thread_selfid":     "Return the kernel thread ID of the calling thread.",
    "gethostuuid":       "Retrieve the host's hardware UUID.",
    "getentropy":        "Get cryptographically-secure random bytes from the kernel.",
    "identitysvc":       "Identity service operations for entitlement/credential checks.",
    "vm_pressure_monitor": "Monitor virtual memory pressure notification events.",
    "grab_pgo_data":     "Retrieve profile-guided optimisation data from the kernel.",
    "persona":           "Create or query process personas for identity sandboxing.",
    "debug_syscall_reject": "Reject debug syscalls for process hardening.",
    "debug_syscall_reject_config": "Configure the debug syscall rejection policy.",
    "tracker_action":    "Perform privacy tracker detection and mitigation actions.",
    "objc_bp_assist_cfg_np": "Configure Objective-C breakpoint assist for debugging.",
    "task_inspect_for_pid": "Obtain a task inspect port for a target process.",
    "task_read_for_pid": "Obtain a task read port for a target process.",
    "log_data":          "Log structured data to the unified kernel log.",
    "net_qos_guideline": "Query network QoS guidelines for the current network conditions.",
    "fmount":            "Mount a filesystem using a file descriptor.",
    "csrctl":            "Configure System Integrity Protection (SIP) state.",
    "oslog_coproc_reg":  "Register a co-processor for the OS unified logging system.",
    "oslog_coproc":      "Log data from a co-processor to the OS unified log.",
    "getauid":           "Get the audit user ID for the calling process.",
    "setauid":           "Set the audit user ID for the calling process.",
    "auditon":           "Perform audit subsystem administrative operations.",
    "audit":             "Write a record to the BSM security audit trail.",
    "getaudit_addr":     "Get the current audit parameters for the calling process.",
    "setaudit_addr":     "Set the audit parameters for the calling process.",
    "auditctl":          "Control the audit subsystem (enable/disable/configure).",
    "audit_session_self": "Get the audit session port for the calling process.",
    "audit_session_join": "Join an existing audit session.",
    "audit_session_port": "Get the Mach port for a named audit session.",
    "fileport_makeport": "Convert a file descriptor to a transferable Mach send port.",
    "fileport_makefd":   "Convert a Mach fileport back to a local file descriptor.",
    "sem_open":          "Open or create a named POSIX semaphore.",
    "sem_close":         "Close an open named POSIX semaphore.",
    "sem_unlink":        "Remove a named POSIX semaphore from the namespace.",
    "sem_wait":          "Decrement a semaphore, blocking the caller if its value is zero.",
    "sem_trywait":       "Attempt to decrement a semaphore without blocking.",
    "sem_post":          "Increment a semaphore, potentially unblocking a waiter.",
    "shm_open":          "Open or create a POSIX shared memory object.",
    "shm_unlink":        "Remove a named POSIX shared memory object.",
    "shmget":            "Obtain a System V shared memory segment identifier.",
    "shmat":             "Attach a System V shared memory segment to the address space.",
    "shmdt":             "Detach a System V shared memory segment.",
    "shmctl":            "Control operations on a System V shared memory segment.",
    "semget":            "Obtain a System V semaphore set identifier.",
    "semop":             "Perform atomic operations on System V semaphores.",
    "semctl":            "Control operations on System V semaphore sets.",
    "msgget":            "Obtain a System V message queue identifier.",
    "msgsnd":            "Send a message to a System V message queue.",
    "msgrcv":            "Receive a message from a System V message queue.",
    "msgctl":            "Control operations on a System V message queue.",
    "mkfifoat":          "Create a named pipe (FIFO) relative to a directory fd.",
    "mknodat":           "Create a device node or special file relative to a dir fd.",
    "openbyid_np":       "Open a file by its filesystem object ID.",
    "recvmsg_x":         "Receive multiple messages from a socket in a single syscall.",
    "sendmsg_x":         "Send multiple messages on a socket in a single syscall.",
    "adjtime":           "Gradually slew the system clock by a small delta.",
    "ntp_adjtime":       "Adjust kernel clock parameters for NTP synchronisation.",
    "ntp_gettime":       "Query the current NTP kernel clock parameters.",
    "sync":              "Flush all pending filesystem writes to disk.",
    "reboot":            "Reboot or halt the system (requires privilege).",
    "revoke":            "Revoke all other processes' access to a terminal device.",
    "acct":              "Enable or disable per-process accounting to a file.",
    "fhopen":            "Open a file by its NFS filehandle.",
    "getfh":             "Get the NFS filehandle for a path.",
    "nfssvc":            "NFS daemon service operations.",
    "funmount":          "Unmount a filesystem by its root file descriptor.",
    "quotactl":          "Manipulate disk quota information for a filesystem.",
    "setsid":            "Create a new session and set the calling process as leader.",
    "getpgid":           "Get the process group ID for a given pid.",
    "getsid":            "Get the session ID for a given pid.",
    "aio_read":          "Initiate an asynchronous I/O read request.",
    "aio_write":         "Initiate an asynchronous I/O write request.",
    "aio_error":         "Check the error status of an outstanding async I/O request.",
    "aio_return":        "Retrieve the return value of a completed async I/O request.",
    "aio_suspend":       "Wait for one or more async I/O requests to complete.",
    "aio_cancel":        "Cancel a pending asynchronous I/O request.",
    "aio_fsync":         "Initiate an asynchronous fsync on a file descriptor.",
    "lio_listio":        "Submit a list of async I/O requests as a single operation.",
    "pselect":           "select with a signal mask and nanosecond timeout.",
    "searchfs":          "Search a filesystem for files matching given criteria.",
    "copyfile":          "Copy a file with metadata using native HFS+/APFS support.",
    "exchangedata":      "Atomically swap the data forks of two files.",
    "getfsstat":         "Get statistics for all currently mounted filesystems.",
    "getfsstat64":       "64-bit variant of getfsstat.",
    "statfs":            "Get filesystem statistics for the filesystem containing a path.",
    "fstatfs":           "Get filesystem statistics for the filesystem of an open fd.",
    "statfs64":          "64-bit statfs by path.",
    "fstatfs64":         "64-bit statfs by file descriptor.",
    "getdirentries":     "Read directory entries into a caller-supplied buffer.",
    "getdirentries64":   "Read directory entries with 64-bit inode support.",
    "getdirentriesattr": "Read directory entries with extended attribute information.",
    "getattrlistat":     "Get extended attributes relative to a directory fd.",
    "setattrlistat":     "Set extended attributes relative to a directory fd.",
    "fgetattrlist":      "Get extended attributes using an open file descriptor.",
    "fsetattrlist":      "Set extended attributes using an open file descriptor.",
    "getxattr":          "Retrieve a named extended attribute from a file by path.",
    "fgetxattr":         "Retrieve a named extended attribute from an open fd.",
    "setxattr":          "Set a named extended attribute on a file by path.",
    "fsetxattr":         "Set a named extended attribute on an open fd.",
    "removexattr":       "Remove a named extended attribute from a file by path.",
    "fremovexattr":      "Remove a named extended attribute from an open fd.",
    "listxattr":         "List all extended attribute names for a file by path.",
    "flistxattr":        "List all extended attribute names for an open fd.",
    "utimes":            "Set the access and modification times for a file by path.",
    "futimes":           "Set the access and modification times using an open fd.",
    "getattrlist":       "Get multiple file/volume attributes in one call.",
    "setattrlist":       "Set multiple file/volume attributes in one call.",
    "getattrlistbulk":   "Read attributes of multiple directory entries at once.",
    "fsgetpath":         "Resolve a filesystem object ID to its current path.",
    "fsctl":             "Perform filesystem-specific control operations by path.",
    "ffsctl":            "Perform filesystem-specific control operations by fd.",
    "initgroups":        "Set the supplementary group access list.",
    "shared_region_check_np": "Check for the dyld shared cache region in the address space.",
    "open_extended":     "Open with extended ACL.",
    "umask_extended":    "umask with extended ACL support.",
    "stat_extended":     "stat with extended ACL.",
    "lstat_extended":    "lstat with extended ACL.",
    "fstat_extended":    "fstat with extended ACL.",
    "chmod_extended":    "chmod with extended ACL.",
    "fchmod_extended":   "fchmod with extended ACL.",
    "access_extended":   "access with extended ACL.",
    "mkfifo_extended":   "mkfifo with extended ACL.",
    "mkdir_extended":    "mkdir with extended ACL.",
    "settid":            "Set the thread identity (UID/GID) for Kerberos.",
    "gettid":            "Get the thread identity previously set by settid.",
    "settid_with_pid":   "Set thread identity matched to a specific process.",
    "setsgroups":        "Set the Kerberos supplementary credentials.",
    "getsgroups":        "Get the Kerberos supplementary credentials.",
    "setwgroups":        "Set Windows token group credentials.",
    "getwgroups":        "Get Windows token group credentials.",
    "setprivexec":       "Set the privilege-execution flag for the calling process.",
    "swapon":            "Add a swap device or file to the swap pool.",
    "flock":             "Apply or remove an advisory lock on a file.",
    "delete":            "Delete a file including its resource fork (HFS+ legacy).",
    "undelete":          "Attempt to recover a recently deleted file (HFS legacy).",
    "pathconf":          "Query filesystem configuration limits for a path.",
    "fpathconf":         "Query filesystem configuration limits for an open fd.",
    "crossarch_trap":    "Cross-architecture system call trap (legacy Rosetta bridge).",
    "__mac_execve":      "Execute a program with a MAC label applied.",
    "__mac_syscall":     "Generic MAC framework system call.",
    "__mac_get_file":    "Get the MAC label of a file by path.",
    "__mac_set_file":    "Set the MAC label of a file by path.",
    "__mac_get_link":    "Get MAC label of a symlink without following it.",
    "__mac_set_link":    "Set MAC label of a symlink.",
    "__mac_get_proc":    "Get the MAC label of a process.",
    "__mac_set_proc":    "Set the MAC label of the calling process.",
    "__mac_get_fd":      "Get the MAC label of an open file descriptor.",
    "__mac_set_fd":      "Set the MAC label of an open file descriptor.",
    "__mac_get_pid":     "Get the MAC label of a process by pid.",
    "__mac_mount":       "Mount with a MAC label.",
    "__mac_get_mount":   "Get the MAC label of a mounted filesystem.",
    "__mac_getfsstat":   "getfsstat with MAC label information.",
    "__pthread_kill":    "Send a signal to a specific pthread within the process.",
    "__pthread_sigmask": "Examine or set the signal mask for the calling pthread.",
    "__sigwait":         "Wait for one of a set of signals to be delivered.",
    "__disable_threadsignal": "Disable signal delivery to the calling thread.",
    "__pthread_markcancel":   "Mark a pthread for cancellation.",
    "__pthread_canceled":     "Acknowledge that the calling pthread has been canceled.",
    "__semwait_signal": "Combined semaphore wait and signal operation.",
    "__pthread_chdir":  "Change working directory for the calling pthread only.",
    "__pthread_fchdir": "fchdir scoped to the calling pthread.",
    "__sigwait_nocancel": "__sigwait without a cancellation point.",
    "__semwait_signal_nocancel": "__semwait_signal without a cancellation point.",
    "issetugid":        "Check whether the process is setuid or setgid.",
    "minherit":         "Control inheritance of memory regions across fork.",
    "mincore":          "Query which pages of a mapped region are resident in RAM.",
    "getdtablesize":    "Return the maximum number of open file descriptors.",
    "syscall":          "Generic indirect system call — dispatch via a syscall number argument.",
    "wait4":            "Wait for a child process to change state and collect status.",
    "waitid":           "Wait for a child process by id, with more control than wait4.",
    "vfork":            "Create a child process sharing the parent's address space.",
    "fdatasync":        "Flush data (but not metadata) for an open file descriptor.",
    "truncate":         "Truncate or extend a file to a specified length by path.",
    "ftruncate":        "Truncate or extend a file to a specified length by fd.",
    "rename":           "Rename or move a file.",
    "mkdir":            "Create a new directory.",
    "rmdir":            "Remove an empty directory.",
    "link":             "Create a hard link to an existing file.",
    "unlink":           "Remove a directory entry and decrement the link count.",
    "symlink":          "Create a symbolic link pointing to a target path.",
    "readlink":         "Read the target of a symbolic link.",
    "chflags":          "Set file flags (e.g. immutable, append-only) by path.",
    "fchflags":         "Set file flags using an open file descriptor.",
    "mknod":            "Create a block or character device special file.",
    "mkfifo":           "Create a named pipe (FIFO special file).",
    "umask":            "Set the file creation mode mask.",
    "chroot":           "Change the root directory of the calling process.",
    "fchdir":           "Change working directory using an open file descriptor.",
    "fchmod":           "Change file permissions using an open file descriptor.",
    "fchown":           "Change file owner and group using an open fd.",
    "lchown":           "Change owner/group of a symlink without following it.",
    "setreuid":         "Set real and effective user IDs.",
    "setregid":         "Set real and effective group IDs.",
    "setgid":           "Set the effective group ID.",
    "setegid":          "Set the effective group ID.",
    "seteuid":          "Set the effective user ID.",
    "setuid":           "Set the user ID.",
    "getuid":           "Get the real user ID.",
    "geteuid":          "Get the effective user ID.",
    "getgid":           "Get the real group ID.",
    "getegid":          "Get the effective group ID.",
    "setgroups":        "Set the list of supplementary group IDs.",
    "getgroups":        "Get the list of supplementary group IDs.",
    "getpgrp":          "Get the process group ID of the calling process.",
    "setpgid":          "Set the process group ID for a process.",
    "setsid":           "Create a new session; calling process becomes session leader.",
    "getlogin":         "Get the login name of the user owning the session.",
    "setlogin":         "Set the login name for the session.",
}

# ════════════════════════════════════════════════════════════════════════
#  Theme  — IDA Pro native palette
#  Background / surface colours match IDA's own dark theme so the panel
#  looks like it shipped with the product.  Category colours reuse the
#  exact hues IDA uses in the disassembly view (types, keywords, numbers,
#  strings, comments …).
# ════════════════════════════════════════════════════════════════════════
_HR_AMBER  = "#E8A000"   # Hex-Rays amber accent (header rule, active tab)
_IDA_SEL   = "#094771"   # IDA active-selection blue
_IDA_SEL2  = "#1F3F5F"   # IDA inactive-selection / hover

DARK_STYLE = f"""
QWidget {{
    background: #1E1E1E;
    color: #D4D4D4;
    font-family: Consolas, 'Courier New', monospace;
    font-size: 9pt;
}}

/* ── header accent separator ──────────────────────────────── */
QFrame#amberSep {{ background: {_HR_AMBER}; border: none; max-height: 2px; }}

QLabel#title   {{ font-weight: bold; color: #D4D4D4; }}
QLabel#stat    {{ color: #6A9955; font-size: 8pt; }}
QLabel#detailTitle {{
    font-size: 11pt;
    font-weight: bold;
    color: #DCDCAA;
    padding: 2px 0;
}}
QLabel#detailDesc {{ color: #9CDCFE; padding: 0 0 4px 0; font-size: 8pt; }}
QLabel#hint   {{ color: #4A4A4A; font-size: 8pt; }}
QLabel#status {{ color: #6A9955; font-size: 8pt; padding: 2px 0; }}

/* ── tables ───────────────────────────────────────────────── */
QTableWidget {{
    gridline-color: #2A2A2A;
    border: 1px solid #3C3C3C;
    alternate-background-color: #252526;
    selection-background-color: {_IDA_SEL};
    selection-color: #FFFFFF;
    outline: none;
}}
QTableWidget::item {{ padding: 1px 6px; border: none; }}
QTableWidget::item:selected {{ background: {_IDA_SEL}; color: #FFFFFF; }}
QTableWidget::item:hover:!selected {{ background: {_IDA_SEL2}; }}
QHeaderView::section {{
    background: #252526;
    color: #858585;
    border: none;
    border-bottom: 1px solid #3C3C3C;
    border-right: 1px solid #2A2A2A;
    padding: 4px 6px;
    font-weight: bold;
    font-size: 8pt;
    font-family: 'Segoe UI', Arial, sans-serif;
}}
QHeaderView::section:hover  {{ background: #2D2D2D; color: #D4D4D4; }}
QHeaderView::section:pressed {{ background: #094771; color: #FFFFFF; }}
QHeaderView::section:last {{ border-right: none; }}

/* ── doc view ─────────────────────────────────────────────── */
QTextEdit {{
    background: #1E1E1E;
    border: 1px solid #3C3C3C;
    color: #D4D4D4;
    selection-background-color: #264F78;
    line-height: 1.4;
}}

/* ── inputs ───────────────────────────────────────────────── */
QLineEdit {{
    background: #3C3C3C;
    border: 1px solid #3C3C3C;
    border-radius: 0;
    padding: 4px 8px;
    color: #D4D4D4;
}}
QLineEdit:focus {{ border: 1px solid #007ACC; background: #2D2D2D; }}
QLineEdit::placeholder {{ color: #5A5A5A; }}

QComboBox {{
    background: #3C3C3C;
    border: 1px solid #3C3C3C;
    border-radius: 0;
    padding: 4px 8px;
    color: #D4D4D4;
}}
QComboBox:focus  {{ border: 1px solid #007ACC; }}
QComboBox::drop-down {{ border: none; width: 20px; }}
QComboBox QAbstractItemView {{
    background: #252526;
    border: 1px solid #3C3C3C;
    selection-background-color: {_IDA_SEL};
    selection-color: #FFFFFF;
    outline: none;
}}

/* ── buttons ──────────────────────────────────────────────── */
QPushButton {{
    background: #3C3C3C;
    border: 1px solid #3C3C3C;
    border-radius: 0;
    padding: 4px 12px;
    color: #D4D4D4;
    min-width: 70px;
}}
QPushButton:hover   {{ background: #4A4A4A; border-color: #007ACC; }}
QPushButton:pressed {{ background: {_IDA_SEL}; color: #FFFFFF; border-color: #007ACC; }}
QPushButton:disabled {{ color: #4A4A4A; border-color: #2A2A2A; background: #1E1E1E; }}
QPushButton#scanBtn {{
    background: #0D3A5E;
    border: 1px solid #007ACC;
    color: #9CDCFE;
    font-weight: bold;
}}
QPushButton#scanBtn:hover   {{ background: {_IDA_SEL}; color: #FFFFFF; }}
QPushButton#scanBtn:pressed {{ background: #062D4A; }}

/* ── splitter ─────────────────────────────────────────────── */
QSplitter::handle {{ background: #3C3C3C; }}
QSplitter::handle:hover  {{ background: #007ACC; }}
QSplitter::handle:pressed {{ background: {_HR_AMBER}; }}

/* ── tabs ─────────────────────────────────────────────────── */
QTabWidget::pane {{ border: 1px solid #3C3C3C; border-top: none; }}
QTabBar::tab {{
    background: #2D2D2D;
    color: #858585;
    padding: 5px 16px;
    border: 1px solid #3C3C3C;
    border-bottom: none;
    margin-right: 1px;
    font-family: 'Segoe UI', Arial, sans-serif;
    font-size: 8.5pt;
}}
QTabBar::tab:selected {{
    background: #1E1E1E;
    color: #D4D4D4;
    border-bottom: 2px solid {_HR_AMBER};
}}
QTabBar::tab:hover:!selected {{ background: #333333; color: #CCCCCC; }}

/* ── scrollbars ───────────────────────────────────────────── */
QScrollBar:vertical   {{ background: #1E1E1E; width: 10px; border: none; }}
QScrollBar:horizontal {{ background: #1E1E1E; height: 10px; border: none; }}
QScrollBar::handle:vertical, QScrollBar::handle:horizontal
    {{ background: #4A4A4A; border-radius: 0; min-height: 20px; min-width: 20px; }}
QScrollBar::handle:vertical:hover, QScrollBar::handle:horizontal:hover
    {{ background: #686868; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; width: 0; }}

/* ── menus / tooltips ─────────────────────────────────────── */
QMenu {{
    background: #252526;
    border: 1px solid #3C3C3C;
    padding: 2px;
}}
QMenu::item {{ padding: 5px 20px 5px 10px; }}
QMenu::item:selected {{ background: {_IDA_SEL}; color: #FFFFFF; }}
QMenu::separator {{ height: 1px; background: #3C3C3C; margin: 3px 0; }}

QToolTip {{
    background: #252526;
    color: #D4D4D4;
    border: 1px solid #3C3C3C;
    padding: 4px 8px;
    font-family: 'Segoe UI', Arial, sans-serif;
    font-size: 8.5pt;
}}
"""

# ════════════════════════════════════════════════════════════════════════
#  Analysis helpers
# ════════════════════════════════════════════════════════════════════════
def _get_syscall_name(num):
    if num is None:
        return "UNKNOWN"
    return IOS_SYSCALLS.get(num & 0xFFFFFF, "UNKNOWN")

def _find_syscall_num(addr):
    for i in range(8):
        disasm = idc.GetDisasm(addr - i * 4)
        if "X16" in disasm and "#" in disasm:
            try:
                num_str = disasm.split("#")[1].split(";")[0].strip().rstrip(",")
                return int(num_str, 0)
            except Exception:
                pass
    return None

def scan_binary():
    entries = []
    base = idaapi.get_imagebase()
    ea   = idaapi.inf_get_min_ea()
    end  = idaapi.inf_get_max_ea()
    while ea < end:
        nxt = ida_bytes.find_bytes(SVC_BYTES, ea)
        if nxt == idaapi.BADADDR or nxt >= end:
            break
        if nxt % 4 == 0:
            num   = _find_syscall_num(nxt)
            name  = _get_syscall_name(num)
            func  = ida_funcs.get_func(nxt)
            fname = ida_name.get_ea_name(func.start_ea) if func else "<no func>"
            entries.append({
                "addr":  nxt,
                "rva":   nxt - base,
                "num":   num,
                "name":  name,
                "fname": fname,
                "cat":   categorize(name),
            })
        ea = nxt + 4
    return entries

# ════════════════════════════════════════════════════════════════════════
#  Background documentation fetcher
# ════════════════════════════════════════════════════════════════════════
class DocFetchThread(QThread):
    result = Signal(str, str)
    error  = Signal(str, str)

    def __init__(self, name):
        super().__init__()
        self.name = name

    def run(self):
        try:
            import requests
            clean = re.sub(r"_nocancel$", "", self.name).lstrip("_")
            clean = re.sub(r"64$", "", clean)
            url = ("https://man.freebsd.org/cgi/man.cgi"
                   f"?query={clean}&sektion=2&format=ascii")
            r = requests.get(url, timeout=10,
                             headers={"User-Agent": "IDA-iOS-SyscallAnalyzer/1.0"})
            r.raise_for_status()
            content = self._extract(r.text, clean)
            if content:
                self.result.emit(self.name, content)
            else:
                self.error.emit(self.name,
                    f"No man page found for '{clean}' in section 2.\n\n"
                    "The syscall may be Darwin-specific and not documented "
                    "in the FreeBSD man pages.")
        except ImportError:
            self.error.emit(self.name,
                "The 'requests' library is not installed.\n"
                "Run in IDA's Python console:\n"
                "  import subprocess, sys\n"
                "  subprocess.run([sys.executable, '-m', 'pip', 'install', 'requests'])")
        except Exception as exc:
            self.error.emit(self.name, f"Fetch failed: {exc}")

    @staticmethod
    def _extract(text, name):
        # Strategy 1: plain-text response (format=ascii with no HTML wrapper)
        if "<html" not in text.lower():
            t = text.strip()
            if len(t) > 80:
                return t

        # Strategy 2: first <pre> … last </pre>  (most common FreeBSD format)
        lo = text.lower()
        s  = lo.find("<pre")
        e  = lo.rfind("</pre>")
        if s != -1 and e != -1 and e > s:
            chunk = _html.unescape(
                re.sub(r"<[^>]+>", "", text[s:e + 6]))
            chunk = chunk.strip()
            if len(chunk) > 80:
                return chunk

        # Strategy 3: strip all HTML from the body
        body_m = re.search(r"<body[^>]*>(.*?)</body>", text,
                           re.DOTALL | re.IGNORECASE)
        body = body_m.group(1) if body_m else text
        # Drop script/style blocks
        body = re.sub(r"<(script|style|nav|table)[^>]*>.*?</(script|style|nav|table)>",
                      "", body, flags=re.DOTALL | re.IGNORECASE)
        body = _html.unescape(re.sub(r"<[^>]+>", "", body))
        body = re.sub(r"\n{3,}", "\n\n", body).strip()
        if len(body) > 80:
            return body
        return None

# ════════════════════════════════════════════════════════════════════════
#  Main UI  (dockable PluginForm)
# ════════════════════════════════════════════════════════════════════════
class SyscallAnalyzerForm(idaapi.PluginForm):
    TITLE = "iOS Syscall Analyzer"

    def OnCreate(self, form):
        self.parent       = self.FormToPyQtWidget(form)
        self._all         = []           # flat list of all scan results
        self._grouped     = {}           # (name, num) -> [entries]
        self._doc_cache   = {}
        self._fetch_thread = None
        self._current_key  = None
        self._setup_ui()
        self._run_scan()

    def OnClose(self, form):
        global _FORM
        _FORM = None
        if self._fetch_thread and self._fetch_thread.isRunning():
            self._fetch_thread.terminate()
            self._fetch_thread.wait(1000)

    # ── Layout ────────────────────────────────────────────────────────
    def _setup_ui(self):
        self.parent.setStyleSheet(DARK_STYLE)
        self.parent.setMinimumSize(1050, 620)

        root = QtWidgets.QVBoxLayout()
        root.setContentsMargins(10, 8, 10, 6)
        root.setSpacing(6)

        # ── Header row ───────────────────────────────────────────────
        hdr = QtWidgets.QHBoxLayout()
        hdr.setSpacing(6)

        title = QtWidgets.QLabel(
            f'<span style="color:{_HR_AMBER};font-weight:bold;">Hex-Rays</span>'
            f'<span style="color:#555;"> &nbsp;›&nbsp; </span>'
            f'<span>iOS Syscall Analyzer</span>')
        title.setObjectName("title")
        hdr.addWidget(title)
        hdr.addStretch()

        self._stat_lbl = QtWidgets.QLabel("")
        self._stat_lbl.setObjectName("stat")
        hdr.addWidget(self._stat_lbl)

        self._scan_btn = QtWidgets.QPushButton("Rescan")
        self._scan_btn.setObjectName("scanBtn")
        self._scan_btn.setFixedSize(78, 24)
        self._scan_btn.clicked.connect(self._run_scan)
        hdr.addWidget(self._scan_btn)

        exp_btn = QtWidgets.QPushButton("Export JSON")
        exp_btn.setFixedSize(88, 24)
        exp_btn.clicked.connect(self._export_json)
        hdr.addWidget(exp_btn)

        root.addLayout(hdr)

        # Amber accent line (Hex-Rays brand separator)
        sep = QtWidgets.QFrame()
        sep.setObjectName("amberSep")
        sep.setFixedHeight(2)
        root.addWidget(sep)

        # Alias so the rest of _setup_ui can use content_l unchanged
        content_l = root

        # Filter row
        flt = QtWidgets.QHBoxLayout()
        self._search = QtWidgets.QLineEdit()
        self._search.setPlaceholderText("Search by name, number, or function…  (Ctrl+F)")
        self._search.textChanged.connect(self._apply_filter)
        flt.addWidget(self._search)
        self._cat_combo = QtWidgets.QComboBox()
        self._cat_combo.addItem("All Categories")
        for cat in CATEGORY_COLORS:
            self._cat_combo.addItem(cat)
        self._cat_combo.setFixedWidth(155)
        self._cat_combo.currentIndexChanged.connect(self._apply_filter)
        flt.addWidget(self._cat_combo)
        content_l.addLayout(flt)

        # Main splitter
        splitter = QtWidgets.QSplitter(Qt.Horizontal)
        splitter.setHandleWidth(1)

        # ── Left: grouped syscall table ──────────────────────────────
        self._table = QtWidgets.QTableWidget()
        self._table.setColumnCount(4)
        self._table.setHorizontalHeaderLabels(["Syscall", "#", "Count", "Category"])
        self._table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self._table.setSelectionMode(QtWidgets.QAbstractItemView.SingleSelection)
        self._table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self._table.setSortingEnabled(True)
        self._table.verticalHeader().setVisible(False)
        self._table.verticalHeader().setDefaultSectionSize(24)
        self._table.setShowGrid(False)
        self._table.setAlternatingRowColors(True)
        hh = self._table.horizontalHeader()
        hh.setSectionResizeMode(0, QtWidgets.QHeaderView.Stretch)
        hh.setSectionResizeMode(1, QtWidgets.QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(2, QtWidgets.QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(3, QtWidgets.QHeaderView.ResizeToContents)
        self._table.itemSelectionChanged.connect(self._on_select)
        self._table.setContextMenuPolicy(Qt.CustomContextMenu)
        self._table.customContextMenuRequested.connect(self._table_ctx_menu)
        splitter.addWidget(self._table)

        # ── Right: detail panel ──────────────────────────────────────
        right_w = QtWidgets.QWidget()
        right_l = QtWidgets.QVBoxLayout(right_w)
        right_l.setContentsMargins(6, 0, 0, 0)
        right_l.setSpacing(4)

        self._detail_title = QtWidgets.QLabel("—")
        self._detail_title.setObjectName("detailTitle")
        right_l.addWidget(self._detail_title)

        self._detail_desc = QtWidgets.QLabel("")
        self._detail_desc.setObjectName("detailDesc")
        self._detail_desc.setWordWrap(True)
        right_l.addWidget(self._detail_desc)

        tabs = QtWidgets.QTabWidget()

        # Tab 1 – Occurrences
        occ_w = QtWidgets.QWidget()
        occ_l = QtWidgets.QVBoxLayout(occ_w)
        occ_l.setContentsMargins(0, 4, 0, 0)
        self._occ_table = QtWidgets.QTableWidget()
        self._occ_table.setColumnCount(3)
        self._occ_table.setHorizontalHeaderLabels(["Address", "RVA", "Function"])
        self._occ_table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self._occ_table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self._occ_table.verticalHeader().setVisible(False)
        self._occ_table.verticalHeader().setDefaultSectionSize(22)
        self._occ_table.setShowGrid(False)
        self._occ_table.setAlternatingRowColors(True)
        oh = self._occ_table.horizontalHeader()
        oh.setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeToContents)
        oh.setSectionResizeMode(1, QtWidgets.QHeaderView.ResizeToContents)
        oh.setSectionResizeMode(2, QtWidgets.QHeaderView.Stretch)
        self._occ_table.doubleClicked.connect(self._jump_to)
        self._occ_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self._occ_table.customContextMenuRequested.connect(self._occ_ctx_menu)
        occ_l.addWidget(self._occ_table)
        hint1 = QtWidgets.QLabel("Double-click or press Enter to navigate to address in IDA")
        hint1.setObjectName("hint")
        occ_l.addWidget(hint1)
        tabs.addTab(occ_w, "Occurrences")

        # Tab 2 – Documentation
        doc_w = QtWidgets.QWidget()
        doc_l = QtWidgets.QVBoxLayout(doc_w)
        doc_l.setContentsMargins(0, 4, 0, 0)
        self._doc_view = QtWidgets.QTextEdit()
        self._doc_view.setReadOnly(True)
        self._doc_view.setFont(QFont("Consolas", 9))
        self._doc_view.setObjectName("docView")
        doc_l.addWidget(self._doc_view)
        doc_foot = QtWidgets.QHBoxLayout()
        self._fetch_btn = QtWidgets.QPushButton("Fetch FreeBSD Man Page")
        self._fetch_btn.setEnabled(False)
        self._fetch_btn.clicked.connect(self._fetch_doc)
        doc_foot.addWidget(self._fetch_btn)
        self._fetch_status = QtWidgets.QLabel("")
        self._fetch_status.setObjectName("hint")
        doc_foot.addWidget(self._fetch_status)
        doc_foot.addStretch()
        doc_l.addLayout(doc_foot)
        tabs.addTab(doc_w, "Documentation")

        right_l.addWidget(tabs)
        splitter.addWidget(right_w)
        splitter.setSizes([390, 660])
        content_l.addWidget(splitter)

        # Status bar
        self._status = QtWidgets.QLabel("Ready — press Rescan to begin")
        self._status.setObjectName("status")
        content_l.addWidget(self._status)

        self.parent.setLayout(root)

        # Keyboard shortcuts (QShortcut is in QtGui in PySide6)
        sc1 = QShortcut(QKeySequence("Ctrl+F"), self.parent)
        sc1.activated.connect(self._search.setFocus)
        sc2 = QShortcut(QKeySequence("Return"), self._occ_table)
        sc2.activated.connect(self._jump_selected_occ)

    # ── Scan ──────────────────────────────────────────────────────────
    def _run_scan(self):
        self._scan_btn.setEnabled(False)
        self._scan_btn.setText("Scanning…")
        self._status.setText("Scanning binary for SVC instructions…")
        QtCore.QCoreApplication.processEvents()

        self._all = scan_binary()

        self._grouped = defaultdict(list)
        for e in self._all:
            self._grouped[(e["name"], e["num"])].append(e)

        self._populate_table()
        unique = len(self._grouped)
        total  = len(self._all)

        # Most common
        if self._grouped:
            top_key = max(self._grouped, key=lambda k: len(self._grouped[k]))
            top_name, top_n = top_key
            top_cnt = len(self._grouped[top_key])
            self._stat_lbl.setText(
                f"{unique} unique  ·  {total} total  ·  most called: {top_name} ({top_cnt}×)")
        else:
            self._stat_lbl.setText("No syscalls found")

        self._status.setText(
            f"Scan complete — {total} SVC instructions · {unique} unique syscalls")
        self._scan_btn.setText("⟳  Rescan")
        self._scan_btn.setEnabled(True)

    # ── Table population ──────────────────────────────────────────────
    def _populate_table(self, filter_text="", filter_cat="All Categories"):
        self._table.setSortingEnabled(False)
        self._table.setUpdatesEnabled(False)
        self._table.setRowCount(0)

        mono_bold = QFont("Consolas", 9)
        mono_bold.setBold(True)
        mono = QFont("Consolas", 9)
        mono_sm = QFont("Consolas", 8)

        for (name, num), entries in self._grouped.items():
            cat = entries[0]["cat"]
            if filter_text:
                ft = filter_text.lower()
                num_str = str(num) if num is not None else ""
                hex_str = hex(num) if num is not None else ""
                fnames  = " ".join(e["fname"] for e in entries).lower()
                if (ft not in name.lower() and ft not in num_str
                        and ft not in hex_str and ft not in fnames
                        and ft not in cat.lower()):
                    continue
            if filter_cat != "All Categories" and cat != filter_cat:
                continue

            row = self._table.rowCount()
            self._table.insertRow(row)

            cat_color = CATEGORY_COLORS.get(cat, "#7f849c")

            # Name
            ni = QtWidgets.QTableWidgetItem(name)
            ni.setFont(mono_bold)
            ni.setForeground(QBrush(QColor(cat_color)))
            ni.setData(Qt.UserRole, (name, num))
            self._table.setItem(row, 0, ni)

            # Number
            num_display = f"0x{num & 0xFFFFFF:X}" if num is not None else "?"
            raw_display = f"0x{num:08X}" if num is not None else "?"
            numi = QtWidgets.QTableWidgetItem(num_display)
            numi.setTextAlignment(Qt.AlignCenter)
            numi.setForeground(QBrush(QColor("#B5CEA8")))
            numi.setFont(mono)
            numi.setToolTip(f"Raw X16 value: {raw_display}")
            self._table.setItem(row, 1, numi)

            # Count
            cnt = len(entries)
            cnti = QtWidgets.QTableWidgetItem(str(cnt))
            cnti.setTextAlignment(Qt.AlignCenter)
            cnt_color = ("#F44747" if cnt >= 10 else
                         "#CE9178" if cnt >= 5  else
                         "#6A9955" if cnt >= 2  else "#5A5A5A")
            cnti.setForeground(QBrush(QColor(cnt_color)))
            cnti.setFont(mono)
            self._table.setItem(row, 2, cnti)

            # Category
            cati = QtWidgets.QTableWidgetItem(cat)
            cati.setTextAlignment(Qt.AlignCenter)
            cati.setForeground(QBrush(QColor(cat_color)))
            cati.setFont(mono_sm)
            self._table.setItem(row, 3, cati)

        self._table.setUpdatesEnabled(True)
        self._table.setSortingEnabled(True)
        self._table.sortByColumn(2, Qt.DescendingOrder)

    def _apply_filter(self):
        self._populate_table(self._search.text(),
                             self._cat_combo.currentText())

    # ── Selection ─────────────────────────────────────────────────────
    def _on_select(self):
        items = self._table.selectedItems()
        if not items:
            return
        key = items[0].data(Qt.UserRole)
        if key is None:
            return
        name, num = key
        self._current_key = key
        entries = self._grouped.get(key, [])

        # Detail header
        num_str = (f"#{num & 0xFFFFFF}  (0x{num & 0xFFFFFF:X})"
                   if num is not None else "#?")
        self._detail_title.setText(f"{name}   {num_str}")

        # Description
        desc = DESCRIPTIONS.get(name, "")
        if not desc:
            for k, v in DESCRIPTIONS.items():
                if k in name or name in k:
                    desc = v
                    break
        self._detail_desc.setText(
            desc or "No local description available — fetch the man page for details.")

        # Occurrences table
        mono = QFont("Consolas", 9)
        self._occ_table.setSortingEnabled(False)
        self._occ_table.setRowCount(0)
        for e in sorted(entries, key=lambda x: x["addr"]):
            r = self._occ_table.rowCount()
            self._occ_table.insertRow(r)

            ai = QtWidgets.QTableWidgetItem(f"0x{e['addr']:016X}")
            ai.setFont(mono)
            ai.setForeground(QBrush(QColor("#569CD6")))
            ai.setData(Qt.UserRole, e["addr"])
            self._occ_table.setItem(r, 0, ai)

            ri = QtWidgets.QTableWidgetItem(f"0x{e['rva']:08X}")
            ri.setFont(mono)
            ri.setForeground(QBrush(QColor("#B5CEA8")))
            self._occ_table.setItem(r, 1, ri)

            fi = QtWidgets.QTableWidgetItem(e["fname"])
            fi.setFont(mono)
            fi.setForeground(QBrush(QColor("#DCDCAA")))
            self._occ_table.setItem(r, 2, fi)

        self._occ_table.setSortingEnabled(True)
        self._fetch_btn.setEnabled(True)

        # Documentation pane
        if name in self._doc_cache:
            self._doc_view.setPlainText(self._doc_cache[name])
            self._fetch_status.setText("(cached)")
        else:
            cat  = entries[0]["cat"] if entries else "?"
            raw  = f"0x{num:08X}" if num is not None else "?"
            base = f"#{num & 0xFFFFFF}" if num is not None else "?"
            self._doc_view.setPlainText(
                f"Syscall  : {name}\n"
                f"Number   : {base}  (raw X16 = {raw})\n"
                f"Category : {cat}\n"
                f"Count    : {len(entries)} occurrence(s)\n\n"
                f"{'─' * 60}\n\n"
                f"{desc or 'No local description available.'}\n\n"
                f"{'─' * 60}\n\n"
                "Press 'Fetch FreeBSD Man Page' for full documentation.\n"
                "Source: man.freebsd.org (Darwin BSD syscall API)\n"
            )
            self._fetch_status.setText("")

    # ── Navigation ────────────────────────────────────────────────────
    def _jump_to(self, index):
        item = self._occ_table.item(index.row(), 0)
        if item:
            addr = item.data(Qt.UserRole)
            if addr:
                ida_kernwin.jumpto(addr)
                self._status.setText(f"Navigated to 0x{addr:016X}")

    def _jump_selected_occ(self):
        rows = self._occ_table.selectedIndexes()
        if rows:
            self._jump_to(rows[0])

    # ── Context menus ─────────────────────────────────────────────────
    def _table_ctx_menu(self, pos):
        items = self._table.selectedItems()
        if not items:
            return
        key = items[0].data(Qt.UserRole)
        if not key:
            return
        name, num = key
        entries = self._grouped.get(key, [])

        menu = QtWidgets.QMenu(self._table)
        if entries:
            act_jump = menu.addAction(f"Jump to first occurrence  (0x{entries[0]['addr']:X})")
            act_jump.triggered.connect(
                lambda: ida_kernwin.jumpto(entries[0]["addr"]))
        menu.addSeparator()
        act_copy_name = menu.addAction("Copy syscall name")
        act_copy_name.triggered.connect(
            lambda: QtWidgets.QApplication.clipboard().setText(name))
        if num is not None:
            act_copy_num = menu.addAction(f"Copy number  (0x{num & 0xFFFFFF:X})")
            act_copy_num.triggered.connect(
                lambda: QtWidgets.QApplication.clipboard().setText(
                    hex(num & 0xFFFFFF)))
        menu.addSeparator()
        act_fetch = menu.addAction("Fetch man page")
        act_fetch.triggered.connect(self._fetch_doc)
        menu.exec_(QCursor.pos())

    def _occ_ctx_menu(self, pos):
        rows = self._occ_table.selectedItems()
        if not rows:
            return
        addr_item = self._occ_table.item(rows[0].row(), 0)
        func_item = self._occ_table.item(rows[0].row(), 2)
        if not addr_item:
            return
        addr = addr_item.data(Qt.UserRole)

        menu = QtWidgets.QMenu(self._occ_table)
        act_jump = menu.addAction("Jump to address in IDA")
        act_jump.triggered.connect(lambda: (
            ida_kernwin.jumpto(addr),
            self._status.setText(f"Navigated to 0x{addr:016X}")
        ))
        menu.addSeparator()
        act_copy_addr = menu.addAction(f"Copy address  (0x{addr:016X})")
        act_copy_addr.triggered.connect(
            lambda: QtWidgets.QApplication.clipboard().setText(hex(addr)))
        if func_item:
            fname = func_item.text()
            act_copy_fn = menu.addAction(f"Copy function name")
            act_copy_fn.triggered.connect(
                lambda: QtWidgets.QApplication.clipboard().setText(fname))
        menu.exec_(QCursor.pos())

    # ── Documentation fetch ───────────────────────────────────────────
    def _fetch_doc(self):
        if not self._current_key:
            return
        if self._fetch_thread and self._fetch_thread.isRunning():
            return
        name = self._current_key[0]
        self._fetch_btn.setEnabled(False)
        self._fetch_status.setText("Fetching…")
        self._doc_view.setPlainText(
            f"Fetching FreeBSD man page for '{name}'…\n\n"
            "Source: man.freebsd.org (section 2)")
        self._fetch_thread = DocFetchThread(name)
        self._fetch_thread.result.connect(self._on_doc_ready)
        self._fetch_thread.error.connect(self._on_doc_error)
        self._fetch_thread.start()

    def _on_doc_ready(self, name, content):
        self._doc_cache[name] = content
        if self._current_key and self._current_key[0] == name:
            self._doc_view.setPlainText(content)
            self._doc_view.verticalScrollBar().setValue(0)
            self._fetch_status.setText("Fetched from man.freebsd.org")
        self._fetch_btn.setEnabled(True)

    def _on_doc_error(self, name, error):
        if self._current_key and self._current_key[0] == name:
            self._doc_view.setPlainText(f"[Error fetching documentation]\n\n{error}")
            self._fetch_status.setText("Fetch failed")
        self._fetch_btn.setEnabled(True)

    # ── Export ────────────────────────────────────────────────────────
    def _export_json(self):
        path, _ = QtWidgets.QFileDialog.getSaveFileName(
            self.parent, "Export Syscalls as JSON", "", "JSON Files (*.json)")
        if not path:
            return
        data = [{
            "name":     e["name"],
            "number":   e["num"],
            "number_hex": hex(e["num"] & 0xFFFFFF) if e["num"] is not None else None,
            "address":  hex(e["addr"]),
            "rva":      hex(e["rva"]),
            "function": e["fname"],
            "category": e["cat"],
        } for e in self._all]
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
        self._status.setText(
            f"Exported {len(data)} entries to {path}")

# ════════════════════════════════════════════════════════════════════════
#  Entry point
# ════════════════════════════════════════════════════════════════════════
_FORM = None

def show_syscall_analyzer():
    global _FORM
    if _FORM is None:
        _FORM = SyscallAnalyzerForm()
    _FORM.Show(SyscallAnalyzerForm.TITLE)

show_syscall_analyzer()
