package scan

import "syscall"

// syscallNoFollow makes opening a staging file fail if its name is a symlink.
const syscallNoFollow = syscall.O_NOFOLLOW
