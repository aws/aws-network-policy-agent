package upgrade

import (
	"encoding/json"
	"fmt"
	"strings"
)

// pinProbeScript prints one JSON object per pin in the agent's program and map
// pin directories, with the object's kernel ID and, for programs, the IDs of
// the maps the program references. A summary object comes last.
//
// It reads the pins directly instead of using aws-eks-na-cli, because the CLI on
// the host is whichever version the last agent installed, and its output lists
// every program on the node rather than the maps a given program uses. The
// nodes have no bpftool.
//
// Offsets are byte offsets into struct bpf_prog_info and struct bpf_map_info
// from include/uapi/linux/bpf.h. Both structs only grow at the tail.
const pinProbeScript = `
import ctypes, errno, json, os, platform, struct, sys

BPF_OBJ_GET = 7
BPF_OBJ_GET_INFO_BY_FD = 15
OFF_ID = 4
OFF_NR_MAP_IDS = 52
OFF_MAP_IDS = 56

SYS_BPF = {"x86_64": 321, "aarch64": 280}
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.syscall.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint]

def bpf(cmd, attr):
    buf = ctypes.create_string_buffer(attr, len(attr))
    ret = libc.syscall(SYS_BPF[platform.machine()], cmd, ctypes.byref(buf), len(attr))
    return ret, ctypes.get_errno()

def obj_get(path):
    path_buf = ctypes.create_string_buffer(path.encode())
    fd, err = bpf(BPF_OBJ_GET, struct.pack("QII", ctypes.addressof(path_buf), 0, 0))
    if fd < 0:
        raise OSError(err, os.strerror(err))
    return fd

def info(fd, buf):
    ret, err = bpf(BPF_OBJ_GET_INFO_BY_FD, struct.pack("IIQ", fd, len(buf), ctypes.addressof(buf)))
    if ret != 0:
        raise OSError(err, os.strerror(err))

def describe(path, is_prog):
    fd = obj_get(path)
    try:
        buf = ctypes.create_string_buffer(512)
        info(fd, buf)
        out = {"id": struct.unpack_from("I", buf.raw, OFF_ID)[0]}
        if is_prog:
            n = struct.unpack_from("I", buf.raw, OFF_NR_MAP_IDS)[0]
            ids = (ctypes.c_uint32 * max(n, 1))()
            buf = ctypes.create_string_buffer(512)
            struct.pack_into("I", buf, OFF_NR_MAP_IDS, n)
            struct.pack_into("Q", buf, OFF_MAP_IDS, ctypes.addressof(ids))
            info(fd, buf)
            out["map_ids"] = sorted(ids[i] for i in range(n))
        return out
    finally:
        os.close(fd)

errors, vanished = [], []
for kind, pin_dir in (("prog", sys.argv[1]), ("map", sys.argv[2])):
    if not os.path.isdir(pin_dir):
        continue
    for entry in sorted(os.listdir(pin_dir)):
        path = os.path.join(pin_dir, entry)
        try:
            obj = describe(path, kind == "prog")
        except OSError as e:
            # A pod being deleted can unpin between listdir and open.
            (vanished if e.errno == errno.ENOENT else errors).append(path + ": " + str(e))
            continue
        obj.update({"kind": kind, "pin": entry})
        print(json.dumps(obj))
print(json.dumps({"summary": True, "errors": errors, "vanished": vanished}))
`

// pinnedObject is one line of pinProbeScript output.
type pinnedObject struct {
	Summary  bool     `json:"summary"`
	Kind     string   `json:"kind"`
	Pin      string   `json:"pin"`
	ID       int      `json:"id"`
	MapIDs   []int    `json:"map_ids"`
	Errors   []string `json:"errors"`
	Vanished []string `json:"vanished"`
}

// pinState is what is pinned under the agent's pin directories on a node.
type pinState struct {
	Progs map[string]pinnedObject // program pin name -> program
	Maps  map[string]int          // map pin name -> map ID
}

func parsePinProbeOutput(output string) (pinState, error) {
	s := pinState{Progs: map[string]pinnedObject{}, Maps: map[string]int{}}
	sawSummary := false
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var o pinnedObject
		if err := json.Unmarshal([]byte(line), &o); err != nil {
			return s, fmt.Errorf("unparseable line %q: %w", line, err)
		}
		switch {
		case o.Summary:
			if len(o.Errors) > 0 {
				return s, fmt.Errorf("reading pins: %s", strings.Join(o.Errors, "; "))
			}
			sawSummary = true
		case o.Kind == "prog":
			s.Progs[o.Pin] = o
		case o.Kind == "map":
			s.Maps[o.Pin] = o.ID
		default:
			return s, fmt.Errorf("unexpected line %q", line)
		}
	}
	if !sawSummary {
		// The script died partway, e.g. on a traceback.
		return s, fmt.Errorf("no summary line in probe output")
	}
	return s, nil
}
