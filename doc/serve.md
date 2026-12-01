# zpaq serve: a protocol for graphical interfaces

`zpaq serve` reads the index of an archive once, keeps every version in
memory, and answers requests on stdin/stdout. An interface can then browse
any version, show the history of a file, search, and extract or test in the
background, without starting zpaq and reading the index again for each
action.

On an archive of 2.15 million paths and 56 versions (183 MB of index), the
server starts in 4 to 7 s. After that, it lists a directory in under 0.1 ms.
Running `zpaq list` instead costs 2.4 to 25 s per click, because every call
reads the whole index again. See [Performance](#performance).

The manual ([`zpaq.pod`](../zpaq.pod)) has the reference of the protocol.
This guide adds examples, the details an interface needs, and a client in
Python.

- [Starting the server](#starting-the-server)
- [Message format](#message-format)
- [Requests](#requests)
- [Extraction and test jobs](#extraction-and-test-jobs)
- [Lifetime of the server](#lifetime-of-the-server)
- [Example client in Python](#example-client-in-python)
- [Performance](#performance)
- [Limits](#limits)

## Starting the server

```sh
zpaq serve backup.zpaq
zpaq serve backup.zpaq -key -        # password on the first line of stdin
zpaq serve "backup??"                # multi-part archive
```

The following options apply:

| Option | Effect |
|---|---|
| `-key` *password* | Open an encrypted archive. With `-key -`, the password is read from the first line of stdin, so that it does not appear in the list of processes. |
| `-threads` *N* | Threads used by `extract` and `test` (default: the number of cores). |
| `-cache` *N* | Megabytes of decoded blocks kept between jobs (default: 512; see [Block cache](#block-cache)). |
| `-noattributes` | Report and restore no attributes. |
| `-only`, `-not`, `--exclude` | Load only the matching paths, as `list` would show them. |

The server always loads every version, so `-until` and `-all` have no
effect.

zpaq first writes `READY` once the index is in memory, or `ERR` and a
message if the archive cannot be read, then it exits with code 2.

```
READY	1	56	2151736	5444	0
```

The fields are the protocol version (1), the number of versions, the number
of paths in all versions, the loading time in milliseconds, and the number
of damaged blocks skipped while reading.

The standard output carries only the protocol. Anything else that zpaq
prints, such as the banner and warnings, goes to the standard error. **An
interface must either read the standard error or redirect it** (to a log
file, or to `/dev/null` or `NUL`): if a pipe is left unread, it fills up
and zpaq blocks.

## Message format

- **Lines.** One request per line, and one line per result. Lines end with
  a line feed. A carriage return before it is ignored in requests and never
  sent in answers.
- **Fields.** Fields are separated by tabs. In the examples below, tabs are
  shown as wide spaces.
- **Escapes.** A path can contain characters that would break a line. In
  paths, in requests and in answers alike, they are written as follows:

  | Character | Written as |
  |---|---|
  | backslash | `\\` |
  | tab | `\t` |
  | line feed | `\n` |
  | carriage return | `\r` |

  Windows names cannot contain these characters, but Unix names can.
- **Paths.** Paths are given as saved in the archive: UTF-8, with `/` as
  the separator, and with the drive letter if there is one (`C:/Users/...`).
  A directory ends with `/`, and the root is the empty string. An archive
  written by old tools can contain names that are not valid UTF-8: decode
  them leniently (`errors="surrogateescape"` or `"replace"` in Python).
- **Versions.** Versions are numbered from 1. Version 0, or a number out of
  range, means the last version.
- **Dates.** Dates are written as 14 digits *YYYYMMDDHHMMSS* in UTC, for
  example `20261130211532`. A date of 0 marks a deleted file in `hist`,
  or a directory that has no entry of its own.
- **Sizes.** Sizes are in bytes. A size of -1 is unknown, which is the case
  for archives in the streaming format.
- **Attributes.** Attributes are a number, as saved in the archive. The low
  byte tells the system and the bits above it hold the value:

  | Low byte | System | Value |
  |---|---|---|
  | 119 (`w`) | Windows | `attr >> 8`: the `FILE_ATTRIBUTE_*` bits (0x10 directory, 0x20 archive, 0x01 read-only, ...) |
  | 117 (`u`) | Unix | `attr >> 8`: the mode, as in `chmod` (`0o755`) |
  | 0 | none | Attributes were not saved |

  For example, 8311 = 0x2077 is `w` with 0x20 (archive), and 4215 =
  0x1077 is `w` with 0x10 (directory).

### Answers

Each request gets zero or more result lines, then one of the following
lines:

```
OK	lines	microseconds	matches
ERR	message
```

- *lines* is the number of result lines sent.
- *microseconds* is the time the server spent on the request.
- *matches* depends on the request: for `find`, it is the number of paths
  found, which can exceed *lines*; for `extract` and `test`, it is the
  number of files and directories selected.

The server reads requests one at a time and answers them in order. A client
may therefore send several requests without waiting, then read the answers
in the same order.

An unknown request, or a request with a wrong number of fields, gets
`ERR unknown request`.

## Requests

### versions

```
versions
V	1	20260908144908	310631	0	19935905715
V	2	20260915081614	7383	651	322887135
...
OK	56	50	56
```

There is one line per version. Its fields are the number, the date, the
number of files added or updated, the number of files deleted, and the
compressed size of its data (-1 for the streaming format).

### ls *directory version*

```
ls	C:/Users/me/projects/	0
D	app/	20261127131254	0	4215	3
F	notes.txt	20261129214814	328	8311	2
OK	2	41	2
```

The answer lists the files and directories directly inside *directory* that
exist at *version*, sorted by name (in byte order). The trailing `/` of
*directory* is optional.

The fields of each line are:

1. `D` or `F`;
2. the name, with a trailing `/` for a directory;
3. the date;
4. the size;
5. the attributes;
6. the number of updates of this path across all versions. This gives the
   length of its `hist`, and a value above 1 can be shown as "has older
   versions".

zpaq does not always save an entry for the parent directories of what was
added. For example, `C:/` is a parent of `C:/Users/me/projects/` but has
no entry. Such a directory is listed with a date, size, attributes and
updates of 0. It is listed only if something below it exists at *version*.

A directory that does not exist gives an empty list, not an error.

### stat *path version*

```
stat	C:/Users/me/projects/	0
S	C:/Users/me/projects/	20261129153827	0	4215	12	48211	6024	7811549312
OK	1	182000	1
```

The fields are the path, its date, size, attributes and number of updates,
then the number of files, the number of directories and the total size in
bytes found below it at any depth. The last three are 0 for a file.

`stat` visits the whole subtree, which takes about 0.06 µs per path (0.13 s
for the root of an archive of 2 million paths). Call it on demand (a properties dialog, a "compute size" action) rather than
once for every row of a listing. A path must end with `/` to be read as a
directory. A path that does not exist at *version* gets `ERR not found`.

### hist *path*

```
hist	C:/Users/me/projects/notes.txt
H	3	20260915105133	291	8311
H	7	20260921084451	0	0
H	9	20261129214814	328	8311
OK	3	12	3
```

The answer has one line per update of the path, in version order. The
fields are the version, the date, the size and the attributes. A date of 0
means the file was deleted in that version. This is what an interface needs
for a "previous versions" view: extract the file at the version of the
chosen line. A path that was never in the archive gets `ERR not found`.

### find *text version* [*max* [*directory*]]

```
find	report	0	100	C:/Users/me/
F	C:/Users/me/projects/app/report.py	20261127131254	5120	8311	4
D	C:/Users/me/projects/reports/	20261012085327	0	4215	1
OK	2	391000	2
```

The answer lists the paths that exist at *version* and contain *text*
anywhere, not only in the last component. The search ignores case, by
simple case folding, for the Latin letters (with those of Latin-1 and Latin
Extended-A), Greek, Cyrillic, Armenian and the full width Latin letters:
`ÉTÉ` finds `été`. It does not ignore accents (`ete` does not find
`été`) and does not normalize Unicode: an `é` saved as `e` followed by a
combining accent, as macOS writes names, matches only the same sequence.

- *max* limits the number of lines sent (default 1000). *matches*, in the
  `OK` line, counts every path found.
- *directory* limits the search to one subtree (default: the whole archive).

Each line has the same fields as in `ls`, but with the full path. The
search visits every path below *directory*, which takes about 0.12 µs per
path: 0.25 s in the server on 2 million paths, and 0.4 s with a client in
Python that reads 1000 results. A *text* with characters outside ASCII
costs more, since every path is turned to lower case first. An interface should therefore wait for the
user to pause typing before it sends the request.

### extract, test, cancel, quit

These requests are described in the next two sections.

## Extraction and test jobs

```
extract	0	D:/restore	0	C:/Users/me/projects/app/	C:/Users/me/projects/notes.txt
OK	0	2100	214
E	progress	52428800	734003200
E	progress	104857600	734003200
...
E	end	ok	201	0	0	734003200
```

`extract` *version destination overwrite path...* starts a job in the
background, then answers at once. In the `OK` line, *matches* is the
number of files and directories selected. The events of the job always
come after this `OK`.

- **Selection.** Each *path* is a file, or a directory ending with `/`
  that brings all its contents. Paths that do not exist at *version* are
  ignored. If nothing is selected, the answer is `ERR nothing to extract`.
- **Destination.** Each *path* is extracted to
  *destination*`/`*name*, where *name* is its last component without the
  `:` of a drive letter. In the example above, the result is
  `D:/restore/app/...` and `D:/restore/notes.txt`. The root `""`,
  given alone, extracts the whole archive below *destination* with its full
  paths, as `zpaq extract -to` would (`D:/restore/C/Users/...`).
  *destination* can use `\` or `/`.
- **Overwrite.** If *overwrite* is `0`, existing files are skipped. If it
  is `1`, they are overwritten, except files whose contents are already
  identical: these only get their date and attributes set.
- **Dates and attributes.** The dates and attributes of files and
  directories are restored, and empty directories are created.

### Block cache

zpaq stores files in blocks of up to 64 MB, compressed as a whole. A block
cannot be decoded from the middle: to get a file, zpaq decodes the block
from its start up to the end of the file. With the methods that model the
context (`-m3` to `-m5`), that takes as long for a file of a few bytes as
for 64 MB of data: one or two minutes at `-m5`.

The server keeps what it decodes, so that this cost is paid once per
block:

- A file whose data was already decoded by an earlier job is written from
  memory, without reading the archive.
- The decoder of a block decoded only up to some file is kept as well,
  when the memory allows it. A file further in the block then continues
  the decoding where it stopped, instead of starting over. A cancelled
  job also leaves its decoder, so that extracting the same file again
  goes on from where the cancel stopped it.

`-cache` *N* bounds the memory of the kept blocks, in MB: the memory
allocated for their decoded bytes plus that of the decoders' models, as
declared by the blocks. The limit is applied each time a block is done:
the decoders of the least recently used blocks are dropped first, then
these blocks. The model of `-m5` declares about 900 MB, so with the
default limit only the decoded bytes of such blocks are kept. `-cache 0`
keeps nothing.

- **Large jobs.** A job that decodes more than the limit (the blocks up
  to the last fragment it needs), such as the extraction of a large
  directory, uses the blocks already kept but adds none: it would only
  replace the blocks of the files opened one by one with its own last
  blocks. It decodes as `zpaq extract` does.
- **Idle server.** After 10 minutes without a job, the cache is emptied
  and its memory given back to the system.
- **Memory while a job runs.** The blocks being decoded are not counted
  until they are done: each thread holds one, as `zpaq extract` does.

Measured on an archive made with `-m5` (Windows 11, Ryzen 7 7840HS), for
two files near the end of the same 64 MB block:

| | Without the cache | With the cache |
|---|---|---|
| First file (975 bytes, at 64.5 MB in the block) | 132 s | 130 s |
| Second file (244 bytes, earlier in the block) | 153 s | 0.1 s |
| Private memory of the server after both | 48 MB | 177 MB, 64 MB of which for the block |

`test` *version path...* works the same way, but it only decompresses the
selected files and checks their SHA-1 checksums, without writing anything.

### Events

While a job runs, the server sends event lines. They always come between
two answers, never inside one. A client reads them in the same stream:
every line that starts with `E` is an event.

- **`E progress` *done total*.** The number of bytes written (or checked)
  so far, out of the total. It is sent at most 4 times per second. Since
  decoding takes most of the time, *done* is the share of the work done
  (bytes to decode, then bytes to write), counted in bytes of the total:
  extracting a small file from the end of a large block moves *done*
  while the block is decoded. Blocks whose method outputs its data at the
  end only (BWT, often chosen by `-m3`) report no progress until then.
  In the streaming format, no progress is reported.
- **`E incomplete` *path*.** A file that was started but not finished,
  because the job was cancelled or failed: it exists at *path*, the
  destination path as written, with part of its contents. One line per
  such file comes just before `E end`. Files with nothing written are not
  listed: they were not created, or, with *overwrite* 1, not truncated, so
  an existing file there is intact. An interface can offer to delete the
  listed files.
- **`E end` *status files skipped errors bytes*.** It is the last event of
  a job. *status* is `ok`, `cancelled`, or `error` followed by a
  message. *files* is the number of files written or tested. *skipped*
  counts the existing files left alone (with *overwrite* 0) and the
  identical ones (with *overwrite* 1). *errors* counts the files that are
  incomplete (listed by `E incomplete`) or that were not written at all. *bytes* is the number of bytes
  written or tested (0 in the streaming format).

Only one job runs at a time: an `extract` or a `test` sent while
another one runs gets `ERR a job is running`. All the other requests are
still answered at once, so the interface stays responsive during a long
extraction.

### cancel

`cancel` stops the running job. The blocks being decompressed are
abandoned within a few milliseconds (10 to 30 ms in the tests), then
`E end cancelled` follows. Files already started are left incomplete,
listed by `E incomplete` and counted in *errors*, so an interface may
offer to delete them. With no running job, `cancel` does nothing and
answers `OK`.

## Lifetime of the server

- **End.** `quit`, or the end of stdin, stops the running job and exits
  with code 0. `quit` itself gets no answer.
- **Changes to the archive.** The server does not see them. After a
  `zpaq add`, start a new server to see the new version. It can keep
  running during the `add`: zpaq only appends to an archive, so the
  versions already loaded stay valid.
- **Reads.** The server reads only the index at startup, then the blocks
  needed by each job.
- **Memory.** It holds about 300 bytes per path (695 MB for 2.15 million
  paths), whatever the size of the data.

## Example client in Python

This client uses only the standard library. A thread reads the output of
the server: answers go to one queue and events to another, so that the
interface can poll the events, for example from a timer.

```python
import queue
import subprocess
import threading

ESC = {'\\': '\\\\', '\t': '\\t', '\n': '\\n', '\r': '\\r'}
UNESC = {'t': '\t', 'n': '\n', 'r': '\r'}


def esc(s):
    return ''.join(ESC.get(c, c) for c in str(s))


def unesc(s):
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == '\\' and i + 1 < len(s):
            i += 1
            c = UNESC.get(s[i], s[i])
        out.append(c)
        i += 1
    return ''.join(out)


class ZpaqError(Exception):
    pass


class ZpaqServer:
    def __init__(self, zpaq, archive, password=None):
        args = [zpaq, 'serve', archive] + (['-key', '-'] if password is not None else [])
        self.p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL)
        if password is not None:
            self.p.stdin.write(password.encode() + b'\n')
            self.p.stdin.flush()
        first = self._read()
        if first is None or first[0] != 'READY':
            raise ZpaqError(first[1] if first else 'zpaq stopped')
        self.versions_count, self.paths_count = int(first[2]), int(first[3])
        self.events = queue.Queue()   # ['E', 'progress' or 'end', ...]
        self._answers = queue.Queue()
        self._lock = threading.Lock()
        threading.Thread(target=self._reader, daemon=True).start()

    def _read(self):
        line = self.p.stdout.readline()
        if not line:
            return None
        return line.rstrip(b'\n').decode('utf-8', 'surrogateescape').split('\t')

    def _reader(self):
        rows = []
        while (r := self._read()) is not None:
            if r[0] == 'E':
                self.events.put(r)
            elif r[0] in ('OK', 'ERR'):
                self._answers.put((r, rows))
                rows = []
            else:
                rows.append([r[0], unesc(r[1]), *r[2:]])
        self._answers.put((['ERR', 'zpaq stopped'], []))

    def request(self, *fields):
        """Send a request and return its result lines, or raise ZpaqError."""
        with self._lock:
            self.p.stdin.write('\t'.join(map(esc, fields)).encode('utf-8', 'surrogateescape') + b'\n')
            self.p.stdin.flush()
            status, rows = self._answers.get()
        if status[0] == 'ERR':
            raise ZpaqError(unesc(status[1]))
        return rows

    def close(self):
        try:
            self.p.stdin.write(b'quit\n')
            self.p.stdin.close()
        except OSError:
            pass
        return self.p.wait()
```

The following example uses it:

```python
srv = ZpaqServer('zpaq', 'backup.zpaq')
for v in srv.request('versions'):
    print('version', v[1], 'of', v[2])
for kind, name, date, size, attr, updates in srv.request('ls', '', 0):
    print(kind, name, size)

srv.request('extract', 0, 'restore', 0, 'src/')
while True:
    ev = srv.events.get()             # in an interface: get_nowait() from a timer
    if ev[1] == 'progress':
        print(f'{int(ev[2]) * 100 // max(int(ev[3]), 1)} %')
    elif ev[1] == 'end':
        print('done:', ev[2:])
        break
srv.close()
```

## Performance

These figures were measured on an x86 PC (Windows 11, zpaq built with
MinGW-w64 `-O3`) with the index of a real backup: 2.15 million paths and
56 versions. The server is compared with `zpaq list` called once per
action, filtered with `-only` and `-until`.

| Action | `zpaq list` per action | `zpaq serve` |
|---|---|---|
| Open, list the versions | 7.5 s | 4 to 7 s (once) |
| List the root | 25 s | 0.03 ms |
| Go down 22 levels | 134 s in total | 2 ms in total |
| Directory of 23,387 entries | 2.7 s | 25 to 40 ms |
| Same at an older version | 1.6 s | 25 to 40 ms |
| Search the whole archive | 3.7 s | 0.4 s |
| Memory | 650 to 830 MB per call | 695 MB, kept |

The times of `zpaq serve` include the client in Python that reads the
answer. The machine was noisy, so the same action varied by up to a factor
of two between runs.

## Limits

- **Archive updates.** The server cannot write to the archive and does not
  see later changes to it (see
  [Lifetime of the server](#lifetime-of-the-server)).
- **Jobs.** Only one `extract` or `test` runs at a time.
- **Search.** `find` folds the case of the scripts listed in
  [find](#find-text-version-max-directory) only, ignores neither accents
  nor Unicode normalization, and visits every path (about 0.12 µs each).
- **Directory sizes.** `ls` gives no size for directories: use `stat`.
- **Cancel at the end of a job.** A `cancel` that arrives just as a job
  ends can turn its status into `cancelled` even though everything was
  written.
- **Streaming format.** Archives in the streaming format (zpaq 6,
  `-method s`) have one version, unknown sizes, and no progress events.
- **Multi-part archives** have not been tested with `serve`.
