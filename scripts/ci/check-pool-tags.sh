#!/usr/bin/env bash
# Refuse any retired *-protected runner tag or BUSBAR_POOL_SUFFIX interpolation anywhere under a
# `tags` key in a GitLab CI YAML file, using Ruby's libyaml AST parser (Psych.parse_stream) so
# quoted keys, flow mappings, explicit keys, anchors/aliases, merge keys, duplicate keys,
# multi-document streams, and multiline sequences are all parsed according to YAML semantics
# without deserializing Ruby objects.
set -euo pipefail
TARGET=${1:-.gitlab-ci.yml}
command -v ruby >/dev/null 2>&1 || {
  echo "FAIL: ruby is required to parse YAML in check-pool-tags.sh" >&2
  exit 1
}
ruby -rpsych -e '
  path = ARGV[0]
  raw = File.read(path)
  stream = Psych.parse_stream(raw, filename: path)
  retired = /(-protected\z|\$\{?BUSBAR_POOL_SUFFIX\}?)/
  bad = []

  stream.children.each_with_index do |doc, doc_idx|
    anchors = {}

    record_anchor = lambda do |node|
      if node && !node.is_a?(Psych::Nodes::Alias) && node.respond_to?(:anchor) && node.anchor
        anchors[node.anchor] = node
      end
    end

    resolve = lambda do |node, seen|
      while node.is_a?(Psych::Nodes::Alias)
        name = node.anchor
        break if seen.include?(name) || !anchors.key?(name)
        seen = seen + [name]
        node = anchors[name]
      end
      [node, seen]
    end

    check_tag_node = lambda do |node, loc, seen|
      record_anchor.call(node)
      node, seen = resolve.call(node, seen)
      case node
      when Psych::Nodes::Scalar
        s = node.value.to_s.strip
        bad << "#{path}: #{loc} = #{s.inspect}" if retired.match?(s)
      when Psych::Nodes::Sequence
        node.children.each_with_index do |item, idx|
          check_tag_node.call(item, "#{loc}[#{idx}]", seen)
        end
      when Psych::Nodes::Mapping
        node.children.each_slice(2) do |k, v|
          record_anchor.call(k)
          check_tag_node.call(v, loc, seen)
        end
      end
    end

    walk = lambda do |node, loc, seen|
      record_anchor.call(node)
      node, seen = resolve.call(node, seen)
      case node
      when Psych::Nodes::Mapping
        node.children.each_slice(2) do |k, v|
          record_anchor.call(k)
          k_res, k_seen = resolve.call(k, seen)
          if k_res.is_a?(Psych::Nodes::Scalar)
            key = k_res.value.to_s
            next_loc = loc.empty? ? key : "#{loc}.#{key}"
            if key == "tags"
              check_tag_node.call(v, next_loc, seen)
            elsif key == "<<"
              # Follow YAML merge targets (single mapping alias or sequence of aliases).
              walk.call(v, loc, seen)
            else
              walk.call(v, next_loc, seen)
            end
          else
            walk.call(k_res, loc, k_seen)
            walk.call(v, loc, seen)
          end
        end
      when Psych::Nodes::Sequence
        node.children.each_with_index do |item, idx|
          walk.call(item, "#{loc}[#{idx}]", seen)
        end
      end
    end

    prefix = stream.children.length > 1 ? "doc[#{doc_idx}]" : ""
    walk.call(doc.root, prefix, []) if doc.root
  end

  unless bad.empty?
    warn "FAIL: retired -protected runner tags and BUSBAR_POOL_SUFFIX are forbidden (use base tags like native, linux, nix):"
    bad.each { |b| warn b }
    exit 1
  end
' "$TARGET"
