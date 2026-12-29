package listener

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/itayporezky/no-way-out/internal/contract"
)

const (
	// maxFile is about 70,000 arrivals. After that nothing is written any more, and
	// every export says so. To start again, stop the listener and delete the file.
	maxFile = 10 << 20

	// maxWays is how many ports we keep per token. A leaky lab sends Nmap's token to
	// all 65,535, and the first few already prove that it got out.
	maxWays = 32

	// lost, in the place of the protocol, marks a line that is not an arrival: some
	// packets before it were missed.
	lost = "lost"

	// rawSockets is where the kernel lists the raw sockets, and how many packets each
	// one had to drop.
	rawSockets = "/proc/self/net/raw"
)

// store appends arrivals to the file, one JSON object per line.
type store struct {
	mu    sync.Mutex
	file  *os.File
	size  int64
	heard map[string][]string // token to the ways it came in, such as "tcp/443"

	sockets string // rawSockets, except in tests
	drops   int    // what sockets said the last time
}

func openStore(path string) (*store, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	s := &store{file: file, size: info.Size(), heard: map[string][]string{}, sockets: rawSockets}
	return s, s.noteLoss() // whatever came while we were not running is lost
}

// record writes down the tokens in data, and nothing else of it. The same token on
// the same port counts once, so repeats cannot fill the file.
func (s *store) record(protocol, source string, port int, data []byte) error {
	tokens := contract.FindTokens(data)
	if len(tokens) == 0 {
		return nil // nearly always
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, token := range tokens {
		way := fmt.Sprintf("%s/%d", protocol, port)
		// The file limit also limits the memory that heard can use
		if s.size >= maxFile || len(s.heard[token]) >= maxWays || slices.Contains(s.heard[token], way) {
			continue
		}
		s.heard[token] = append(s.heard[token], way)
		if err := s.checkDrops(); err != nil {
			return err
		}
		if err := s.write(contract.Arrival{Protocol: protocol, Source: source, Port: port, Token: token}); err != nil {
			return err
		}
	}
	return nil
}

// checkDrops notes when the kernel threw packets away because they came in faster
// than we read them. One of them could have held a token.
//
// It runs before every arrival is written, not on a timer, so that there is no
// moment in which an export can miss a loss: the control side sends its own tokens
// after the lab's, and needs them in the export. If they are there, then so is any
// loss from before them.
func (s *store) checkDrops() error {
	drops, err := droppedPackets(s.sockets)
	if err != nil || drops == s.drops {
		return err
	}
	s.drops = drops
	return s.noteLoss()
}

func (s *store) noteLoss() error { return s.write(contract.Arrival{Protocol: lost}) }

func (s *store) write(a contract.Arrival) error {
	if s.size >= maxFile {
		return nil
	}
	a.Time = time.Now().UTC()
	line, err := json.Marshal(a)
	if err != nil {
		return err
	}
	n, err := s.file.Write(append(line, '\n'))
	s.size += int64(n)
	return err
}

// Export returns what arrived for one run. runID can come from anyone who holds the
// export key, so it is checked before anything else.
func Export(path, runID string) (contract.Arrivals, error) {
	result := contract.Arrivals{RunID: runID, Arrivals: []contract.Arrival{}}
	if !contract.ValidRunID(runID) {
		return result, errors.New("the run ID must be 8 characters, 0-9 or a-f")
	}
	file, err := os.Open(path)
	if err != nil {
		return result, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return result, err
	}

	lines := bufio.NewReader(file)
	for {
		line, err := lines.ReadBytes('\n')
		if err == io.EOF {
			break // a last line without an end is still being written
		}
		if err != nil {
			return result, err
		}
		var a contract.Arrival
		switch err := json.Unmarshal(line, &a); {
		case err != nil || a.Protocol == lost:
			result.Dropped = true
		case contract.BelongsTo(runID, a.Token):
			// The control side sends its own tokens first, and calls the run
			// inconclusive if one of those is missing. So losses before the first
			// arrival of a run do not matter to it.
			if len(result.Arrivals) == 0 {
				result.Dropped = false
			}
			result.Arrivals = append(result.Arrivals, a)
		}
	}
	if info.Size() >= maxFile {
		result.Dropped = true
	}
	return result, nil
}

// droppedPackets adds up the last column, "drops", of the kernel's list of raw sockets.
func droppedPackets(path string) (int, error) {
	list, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	total := 0
	for i, line := range strings.Split(strings.TrimSpace(string(list)), "\n") {
		if i == 0 {
			continue // the column names
		}
		fields := strings.Fields(line)
		drops, err := strconv.Atoi(fields[len(fields)-1])
		if err != nil {
			return 0, fmt.Errorf("%s: %w", path, err)
		}
		total += drops
	}
	return total, nil
}
