package labfile

import (
	"fmt"
	"slices"

	"go.yaml.in/yaml/v4"
)

// checker walks the YAML tree and collects problems, so that one run shows them
// all. We do not load into a struct: that drops empty list items without an
// error, and forgets a whole section when one of its keys is there twice.
//
// Every reading function takes nil for "not in the file" and then does nothing:
// fields has already complained if the key was required.
type checker struct {
	problems []problem
}

func (c *checker) bad(at *yaml.Node, format string, args ...any) {
	c.problems = append(c.problems, problem{at.Line, fmt.Sprintf(format, args...)})
}

type entry struct {
	key, value *yaml.Node
}

// mapping reads "key: value" pairs in the order of the file.
func (c *checker) mapping(n *yaml.Node, what string) []entry {
	if n == nil {
		return nil
	}
	if n.Kind != yaml.MappingNode || len(n.Content) == 0 {
		c.bad(n, "%s must be a list of \"key: value\" pairs", what)
		return nil
	}
	var entries []entry
	seen := map[string]int{}
	for i := 0; i < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		if line, again := seen[key.Value]; again {
			c.bad(key, "%q is already on line %d", key.Value, line)
			continue
		}
		seen[key.Value] = key.Line
		entries = append(entries, entry{key, value})
	}
	return entries
}

// fields reads a mapping whose keys are fixed.
func (c *checker) fields(n *yaml.Node, what string, required, optional []string) map[string]*yaml.Node {
	entries := c.mapping(n, what)
	if entries == nil {
		return nil
	}
	fields := map[string]*yaml.Node{}
	for _, e := range entries {
		if !slices.Contains(required, e.key.Value) && !slices.Contains(optional, e.key.Value) {
			c.bad(e.key, "%s has no key %q", what, e.key.Value)
		}
		fields[e.key.Value] = e.value
	}
	for _, key := range required {
		if fields[key] == nil {
			c.bad(n, "%s needs the key %q", what, key)
		}
	}
	return fields
}

// list reads a list that is not empty.
func (c *checker) list(n *yaml.Node, what string) []*yaml.Node {
	if n == nil {
		return nil
	}
	if n.Kind != yaml.SequenceNode || len(n.Content) == 0 {
		c.bad(n, "%s must be a list with at least one item, or be left out", what)
		return nil
	}
	return n.Content
}

// text reads a single value. It returns "" only after it has complained.
func (c *checker) text(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	if n.Kind != yaml.ScalarNode || n.ShortTag() == "!!null" || n.Value == "" {
		c.bad(n, "one value is expected here")
		return ""
	}
	return n.Value
}
