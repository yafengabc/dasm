package mcpserver

import (
	"fmt"
	"os"
	"sync"

	"github.com/tinyagent/dasm/internal/analyzer"
	"github.com/tinyagent/dasm/internal/arch"
)

// analysisCache memoises analysis results. Analysing a large binary takes
// seconds, and an agent typically issues a burst of tool calls against the same
// file, so the cache is the difference between usable and unusable latency.
//
// The key covers path, size, modification time and the forced architecture.
type analysisCache struct {
	mu      sync.Mutex
	max     int
	order   []string
	entries map[string]*cacheEntry
}

type cacheEntry struct {
	res *analyzer.Result
}

// analyzeRequest is the cacheable part of a tool call.
type analyzeRequest struct {
	Path         string
	ISA          arch.ISA
	Base         uint64
	NoHeuristics bool
	MinString    int
}

func (r analyzeRequest) key() string {
	fi, err := os.Stat(r.Path)
	size, mtime := int64(-1), int64(0)
	if err == nil {
		size, mtime = fi.Size(), fi.ModTime().UnixNano()
	}
	return fmt.Sprintf("%s|%d|%d|%s|%d|%t|%d", r.Path, size, mtime, r.ISA, r.Base, r.NoHeuristics, r.MinString)
}

func newAnalysisCache(max int) *analysisCache {
	if max <= 0 {
		max = 1
	}
	return &analysisCache{max: max, entries: map[string]*cacheEntry{}}
}

// get returns a cached result or analyses the file.
func (c *analysisCache) get(req analyzeRequest) (*analyzer.Result, error) {
	key := req.key()
	c.mu.Lock()
	if e, ok := c.entries[key]; ok {
		c.mu.Unlock()
		return e.res, nil
	}
	c.mu.Unlock()

	res, err := analyzer.AnalyzeAt(req.Path, req.ISA, req.Base, analyzer.Options{
		NoHeuristics: req.NoHeuristics,
		MinStringLen: req.MinString,
	})
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; !exists {
		if len(c.order) >= c.max {
			oldest := c.order[0]
			c.order = c.order[1:]
			delete(c.entries, oldest)
		}
		c.entries[key] = &cacheEntry{res: res}
		c.order = append(c.order, key)
	}
	return res, nil
}

// len reports the number of cached analyses (used by tests).
func (c *analysisCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
