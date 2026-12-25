# seal-audit

A sealed bootc image proves what is on disk. seal-audit reports what is
running that did not come from it: a usr overlay, a system extension, a
container, a binary or script in `/var`, code that only exists in memory, a
live patch.

It is a visibility tool. It doesn't block, stop or change anything, and a clean
report doesn't mean that a host is secure; see [Limits](#limits).

## Use

As root, on a booted image:

    seal-audit scan                 # what isn't from the image
    seal-audit scan --show-allowed  # and what the image's allow list approves
    seal-audit scan --show-all      # and what is from the image
    seal-audit scan --json

| Exit code | Meaning |
| --- | --- |
| 0 | Nothing found that isn't from the image or approved by it |
| 1 | Findings |
| 2 | Incomplete: something couldn't be checked, whether or not there are findings |
| 3 | Error, no report |

## How it decides

The root of a sealed system is a composefs mount that the kernel only serves
image files from, checking each one's fs-verity digest when it is opened. But
root can make a mount that claims to be the same image and move it below every
process. So the scan hashes each executable and executable mapping, wherever it
is, and looks it up in the booted image's file list. The list comes from the
composefs image that the root mount names, and is only used if the digest of
what was read is the one in the mount. If a file that was hashed is on the root
mount but not in the list, the system isn't sealed. The rest of the mount isn't
looked at.

Root can mount anything over `/proc/PID`, `/proc/cmdline` or `/sys`. The scan
doesn't look there: it makes read-only mounts of the kernel's filesystems for
itself, which no path leads to, and reports what is mounted over the host's. If
it can't, as without root's privileges or in a container, the system counts as
not sealed and the scan as incomplete.

| Class | Meaning |
| --- | --- |
| From the image | The image's contents, on its mount or at the image's path (as through a usr overlay) |
| Image content, elsewhere | An image file's contents, run from another path |
| Has fs-verity, not image | It can't be changed, which says nothing about where it is from |
| Unverified file | Any other file |
| Memory only | A memfd, a deleted file, executable memory without a file |
| Unverifiable code | Code on a command line or standard input, exported shell functions, or variables such as `LD_PRELOAD` that lead out of the image or to a file that is gone |

The first lines say whether the system is sealed, and why not. After a soft
reboot the running image is no longer the one on the kernel command line, so
the system counts as not sealed until the next full boot.

## Allow list

`/usr/lib/seal-audit/allow.json` in the image approves known drift:

    [
      {"type": "file", "digest": "sha512-12:<hex>", "owner": "...", "reason": "..."},
      {"type": "unit", "unit": "job.service", "owner": "...", "reason": "..."}
    ]

A `file` entry approves contents, wherever they run from. The digest is in the
report, or from `fsverity digest --hash-alg=sha512 --compact FILE`. A `unit`
entry approves inline code run by a service directly in `system.slice`, if the
unit file is the image's and there is no drop-in, alias or other unit file from
elsewhere that could change it. An instance such as `job@a.service` needs a unit
file by that full name. Containers, extensions and kernel modules can't be
approved yet.

The list is only used on a sealed system, and only when it has the digest that
the image lists for it. `/usr/lib/seal-audit/config.json` is optional:
`{"allow_list_sources": [], "command_lines": "hash"}` turns the list off and
records digests of flagged command lines instead of their redacted text.

## Limits

- The host reports about itself. Root or a compromised kernel can hide from it.
- It is a snapshot. What ran and exited before the scan isn't in it.
- Code written into a running process leaves no file to check.
- Command lines, environments, cgroups and container names can be forged by
  the user being audited. Root can move a process into an approved service.
- Secrets are redacted by pattern: known options, names like `password=`, URLs
  and headers. A secret in any other form is in the report. Use
  `"command_lines": "hash"` if that matters.
- A root mount that was replaced by root is only noticed by changed files that
  the scan hashes: running programs, their libraries, scripts named on a command
  line or read as standard input, and files that variables such as `LD_PRELOAD`
  or `BASH_ENV` name. Changes in files that a program only opens, such as
  imported Python modules, aren't, and the system can still count as sealed.
- Unit files are read as they are now, not as they were when a service started.
- Root can make the scan hang with a FUSE filesystem, by using it below an
  overlay, behind a symlink or after detaching it. The scan then gives up after
  300 seconds (`--timeout`) with exit code 3 and no report.
- Some distributions export a `which` function into login shells. Scripts started
  from there are reported for it.
- For scripts it knows the common shells, Python, Perl, Ruby, Node and Java. It
  sees what a command line names, not what a script imports.
- Kernel modules are compared with the image by name.
- Systemd units, changes in `/etc` and BPF programs aren't checked yet.
- Only composefs systems are supported.

## Build and test

`just static` builds a static binary in a container, as `/seal-audit` in
`localhost/seal-audit`. Copy it into an image before that is sealed: the tool
checks that its own code is from the image, and says so if it isn't.

`just check` runs the unit tests. `just vm-images vm-test` causes each kind of
drift on real sealed VMs. It needs `bcvk`, and `localhost/bootc` from
`just build-sealed` in a bootc checkout that `BOOTC_DIR` points at.
