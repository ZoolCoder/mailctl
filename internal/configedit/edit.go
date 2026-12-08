// Package configedit makes small, comment-preserving changes to a mailctl
// config file. It edits the YAML node tree rather than round-tripping through
// the config structs, which would delete every comment in the file.
//
// Comments, key order, and quoting all survive an edit, because the
// yaml.Node tree carries them. Blank lines do not: yaml.Node has no node
// representing a blank line, so re-encoding the tree drops every blank line
// in the file, not just ones near the edited section. Callers that edit a
// hand-formatted file should tell the operator; see main's
// noteConfigRewritten.
package configedit

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/zoolcoder/mailctl/internal/config"
	"github.com/zoolcoder/toolshell/fsutil"
	"gopkg.in/yaml.v3"
)

// envName is what passwordEnv holds: the name of a variable.
var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// noReference refuses a value holding "${": config.Load expands it, so a
// reference written here would print the variable, such as a provider
// token, wherever the config is shown.
func noReference(values ...string) error {
	for _, v := range values {
		if strings.Contains(v, "${") {
			return fmt.Errorf("%q holds a variable reference; a config edit writes values only", v)
		}
	}
	return nil
}

// AddMailbox appends a mailbox to a domain.
func AddMailbox(path, domain, address, passwordEnv string) error {
	if err := noReference(address); err != nil {
		return err
	}
	if passwordEnv != "" && !envName.MatchString(passwordEnv) {
		return fmt.Errorf("password env %q is not a variable name", passwordEnv)
	}
	return edit(path, func(d *yaml.Node) error {
		list, err := ensureSequence(d, domain, "mailboxes")
		if err != nil {
			return err
		}
		for _, item := range list.Content {
			if strings.EqualFold(scalarField(item, "address"), address) {
				return fmt.Errorf("mailbox %s is already in the config for %s", address, domain)
			}
		}

		entry := mapping(
			"address", address,
		)
		if passwordEnv != "" {
			appendPair(entry, "passwordEnv", passwordEnv)
		}
		list.Content = append(list.Content, entry)
		return nil
	}, domain)
}

// RemoveMailbox drops a mailbox from a domain. It does not delete the mailbox
// at the provider; that happens on the next apply with -prune.
func RemoveMailbox(path, domain, address string) error {
	return edit(path, func(d *yaml.Node) error {
		list, err := mutableSequence(d, domain, "mailboxes")
		if err != nil {
			return err
		}
		kept := list.Content[:0]
		found := false
		for _, item := range list.Content {
			if strings.EqualFold(scalarField(item, "address"), address) {
				found = true
				continue
			}
			kept = append(kept, item)
		}
		if !found {
			return fmt.Errorf("mailbox %s is not in the config for %s", address, domain)
		}
		list.Content = kept
		return nil
	}, domain)
}

// AddAlias appends an alias to a domain.
func AddAlias(path, domain, match string, to []string) error {
	if err := noReference(append([]string{match}, to...)...); err != nil {
		return err
	}
	return edit(path, func(d *yaml.Node) error {
		list, err := ensureSequence(d, domain, "aliases")
		if err != nil {
			return err
		}
		for _, item := range list.Content {
			if strings.EqualFold(scalarField(item, "match"), match) {
				return fmt.Errorf("alias %s is already in the config for %s", match, domain)
			}
		}

		entry := mapping("match", match)
		targets := &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle}
		for _, address := range to {
			targets.Content = append(targets.Content, scalar(address))
		}
		entry.Content = append(entry.Content, scalar("to"), targets)
		list.Content = append(list.Content, entry)
		return nil
	}, domain)
}

// RemoveAlias drops an alias from a domain.
func RemoveAlias(path, domain, match string) error {
	return edit(path, func(d *yaml.Node) error {
		list, err := mutableSequence(d, domain, "aliases")
		if err != nil {
			return err
		}
		kept := list.Content[:0]
		found := false
		for _, item := range list.Content {
			if strings.EqualFold(scalarField(item, "match"), match) {
				found = true
				continue
			}
			kept = append(kept, item)
		}
		if !found {
			return fmt.Errorf("alias %s is not in the config for %s", match, domain)
		}
		list.Content = kept
		return nil
	}, domain)
}

// edit loads the file, hands the requested domain's mapping node to mutate,
// and commits the result. The write is transactional: commit validates the
// rendered document before path is touched, so a mutate that would produce
// an invalid config leaves the original file untouched.
func edit(path string, mutate func(domain *yaml.Node) error, domainName string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config %s: %w", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat config %s: %w", path, err)
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse config %s: %w", path, err)
	}
	if len(doc.Content) == 0 {
		return fmt.Errorf("config %s is empty", path)
	}
	root := doc.Content[0]

	domains := findSequence(root, "domains")
	if domains == nil {
		return fmt.Errorf("config %s has no domains list", path)
	}
	var target *yaml.Node
	for _, item := range domains.Content {
		if strings.EqualFold(scalarField(item, "name"), domainName) {
			target = item
			break
		}
	}
	if target == nil {
		return fmt.Errorf("domain %s is not in %s", domainName, path)
	}

	if err := mutate(target); err != nil {
		return err
	}

	var out strings.Builder
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(2)
	if err := encoder.Encode(&doc); err != nil {
		return fmt.Errorf("render config %s: %w", path, err)
	}
	if err := encoder.Close(); err != nil {
		return fmt.Errorf("render config %s: %w", path, err)
	}

	return commit(path, domainName, []byte(out.String()), info.Mode().Perm())
}

// commit validates rendered before path is touched, so a rejected edit
// leaves path byte-identical to before the call. Then fsutil.WriteFile
// replaces the file atomically with its mode kept, and when path is a
// symlink, as a dotfiles manager makes it, it replaces the file the link
// names and the link stays.
func commit(path, domainName string, rendered []byte, mode os.FileMode) error {
	if _, err := config.Parse(rendered, path, os.Getenv); err != nil {
		return fmt.Errorf("edit to domain %s would leave %s unloadable, so it was not written: %w",
			domainName, path, err)
	}
	if err := fsutil.WriteFile(path, rendered, mode); err != nil {
		return fmt.Errorf("replace config %s: %w", path, err)
	}
	return nil
}

func findSequence(mappingNode *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(mappingNode.Content); i += 2 {
		if mappingNode.Content[i].Value == key {
			return mappingNode.Content[i+1]
		}
	}
	return nil
}

// ensureSequence returns the sequence node under key on an add path, creating
// an empty one if key is absent and replacing it in place if it is a bare
// null scalar (e.g. "mailboxes:" with no value, which the encoder would
// otherwise silently discard any append to). It refuses to hand back a node
// this package cannot safely append to: a YAML alias, since appending to an
// alias node never reaches the anchor it points to, or an anchored sequence,
// since appending there would also be visible to every domain that aliases
// the anchor.
func ensureSequence(mappingNode *yaml.Node, domain, key string) (*yaml.Node, error) {
	existing := findSequence(mappingNode, key)
	if existing == nil {
		list := &yaml.Node{Kind: yaml.SequenceNode}
		mappingNode.Content = append(mappingNode.Content, scalar(key), list)
		return list, nil
	}

	switch {
	case existing.Kind == yaml.AliasNode:
		return nil, fmt.Errorf(
			"domain %s: %s is a YAML alias to &%s; edit the anchor directly instead",
			domain, key, existing.Value)
	case existing.Kind == yaml.SequenceNode:
		if existing.Anchor != "" {
			return nil, fmt.Errorf(
				"domain %s: %s is anchored as &%s and shared with other domains; edit the anchor directly instead",
				domain, key, existing.Anchor)
		}
		return existing, nil
	case isNullScalar(existing):
		existing.Kind = yaml.SequenceNode
		existing.Tag = ""
		existing.Value = ""
		existing.Style = 0
		existing.Content = nil
		return existing, nil
	default:
		return nil, fmt.Errorf("domain %s: %s is not a sequence", domain, key)
	}
}

// mutableSequence is ensureSequence's counterpart for a remove path: it never
// creates or repairs anything, and treats a missing, null, or alias section
// alike, since none of them has anything for the caller to remove. It refuses
// an anchored sequence for the same reason ensureSequence does.
func mutableSequence(mappingNode *yaml.Node, domain, key string) (*yaml.Node, error) {
	existing := findSequence(mappingNode, key)
	if existing == nil || isNullScalar(existing) {
		return nil, fmt.Errorf("domain %s has no %s block", domain, key)
	}
	if existing.Kind == yaml.AliasNode {
		return nil, fmt.Errorf(
			"domain %s: %s is a YAML alias to &%s; edit the anchor directly instead",
			domain, key, existing.Value)
	}
	if existing.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("domain %s: %s is not a sequence", domain, key)
	}
	if existing.Anchor != "" {
		return nil, fmt.Errorf(
			"domain %s: %s is anchored as &%s and shared with other domains; edit the anchor directly instead",
			domain, key, existing.Anchor)
	}
	return existing, nil
}

func isNullScalar(node *yaml.Node) bool {
	return node.Kind == yaml.ScalarNode && node.Tag == "!!null"
}

func scalarField(mappingNode *yaml.Node, key string) string {
	for i := 0; i+1 < len(mappingNode.Content); i += 2 {
		if mappingNode.Content[i].Value == key {
			return mappingNode.Content[i+1].Value
		}
	}
	return ""
}

func scalar(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}

func mapping(pairs ...string) *yaml.Node {
	node := &yaml.Node{Kind: yaml.MappingNode}
	for i := 0; i+1 < len(pairs); i += 2 {
		appendPair(node, pairs[i], pairs[i+1])
	}
	return node
}

func appendPair(mappingNode *yaml.Node, key, value string) {
	mappingNode.Content = append(mappingNode.Content, scalar(key), scalar(value))
}
