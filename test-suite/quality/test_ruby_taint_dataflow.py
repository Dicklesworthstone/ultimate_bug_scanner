"""Independent Ruby URL/path flow oracle (mj1j.5), authored before the engine.

These fixtures describe Ruby value flow and concrete API arguments. Names such
as safe_url confer no trust. Expected locations identify actual sink calls,
including sinks reached through selected local helpers. The public companion
uses the real UBS executable; enable it with UBS_RUBY_TAINT_E2E=1.
"""
from __future__ import annotations

import contextlib
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import textwrap
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[2]
HELPERS = ROOT / 'modules/helpers'
sys.path.insert(0, str(HELPERS))
from ubs_core.analyzers import taint_ruby_traversal, taint_ruby_url
from ubs_core.registry import RunContext
from test_keep_temp import prevent_child_deletion

URL = 'ruby.taint.outbound_url'
PATH = 'ruby.taint.path_traversal'
EVAL = 'ruby.security.eval-family'
DISPATCH = 'ruby.security.dynamic-dispatch'
COMMAND = 'ruby.security.backticks-interpolated'
SHELL_COMMAND = 'ruby.security.shell-single-string'
SHELL_ARGV = 'ruby.security.shell-interpreter-argv'
EXECUTABLE = 'ruby.security.command-executable'
SQL = 'ruby.security.sql-injection'
TARGET_RULES = {URL, PATH, EVAL, DISPATCH, COMMAND, SQL, SHELL_COMMAND, SHELL_ARGV, EXECUTABLE}
URL_CHECK = "uri.scheme == 'https' && ['api.example.com'].include?(uri.host)"
PATH_CHECK = 'target.start_with?(base + File::SEPARATOR) || target == base'


@dataclass(frozen=True)
class Case:
    name: str
    rule: str
    code: str
    lines: tuple[int, ...]

    @property
    def source(self):
        return textwrap.dedent(self.code).strip('\n') + '\n'


ARGUMENT_MUTATION_CASES = (
    Case('argument_mutation_append_aliases', PATH, '''
        def replace_path(value)
          value.replace(params[:path])
          ''
        end
        path = 'fixed.txt'
        alias_path = path
        path.concat(replace_path(path))
        File.read(path)
        File.read(alias_path)''', (8, 9)),
    Case('argument_mutation_array_append', PATH, '''
        def fill_paths(values)
          values.push(params[:path])
          'fixed.txt'
        end
        paths = []
        paths.push(fill_paths(paths))
        File.read(paths.first)''', (7,)),
    Case('argument_mutation_returned_alias', URL, '''
        def replace_url(value)
          value.replace(params[:url])
          ''
        end
        target = 'https://api.example.com/'
        result = target.concat(replace_url(target))
        Net::HTTP.get(URI.parse(result))''', (7,)),
    Case('argument_mutation_replacement_control', PATH, '''
        def replace_path(value)
          value.replace(params[:path])
          'fixed.txt'
        end
        path = 'initial.txt'
        alias_path = path
        path.replace(replace_path(path))
        File.read(path)
        File.read(alias_path)''', ()),
    Case('argument_mutation_rootless_exception_alternative', PATH, '''
        path = 'fixed'
        if params[:choose]
          alias_path = path
        else
          begin
            raise params[:path]
          rescue StandardError => error
            alias_path = error.message
          end
        end
        path.concat('x')
        File.read(path)''', ()),
    Case('argument_mutation_shovel_rhs', PATH, '''
        def replace_path(value)
          value.replace(params[:path])
          ''
        end
        path = 'fixed.txt'
        path << replace_path(path)
        File.read(path)''', (7,)),
    Case('argument_mutation_index_receiver', PATH, '''
        def replace_index(value)
          value.replace(params[:path])
          0
        end
        path = 'fixed.txt'
        result = path[replace_index(path), 1000]
        File.read(result)''', (7,)),
    Case('argument_mutation_direct_argument_cleans_receiver', PATH, '''
        path = params[:path]
        path.concat(path.replace('fixed.txt'))
        File.read(path)''', ()),
)
ARGUMENT_MUTATION_BY_NAME = {case.name: case for case in ARGUMENT_MUTATION_CASES}

# A selected helper's mutation summary still replays conservatively. Keep the
# native clean oracle visible without claiming strong cross-helper erasure.
ARGUMENT_MUTATION_CLEAN_HELPER_FOLLOWUP = Case('argument_mutation_argument_cleans_receiver', PATH, '''
    def clear_path(value)
      value.replace('fixed.txt')
      ''
    end
    path = params[:path]
    path.concat(clear_path(path))
    File.read(path)''', ())


# Ruby evaluates operands before dispatch but retains the referenced objects.
# Later operands can change an earlier object's contents without replacing its
# captured reference. These expectations follow the actual File/HTTP arguments,
# independently of the analyzer's alias and summary representation.
CAPTURED_ARGUMENT_CASES = (
    Case('captured_argument_native_path', PATH, '''
        def replace_path(value)
          value.replace(params[:path])
          0
        end
        path = 'fixed.txt'
        File.read(path, replace_path(path))''', (6,)),
    Case('captured_argument_helper_path', PATH, '''
        def inspect_path(value, unused)
          File.read(value)
        end
        path = 'fixed.txt'
        inspect_path(path, path.replace(params[:path]))''', (2,)),
    Case('captured_argument_clean_overwrite', PATH, '''
        def inspect_path(value, unused)
          File.read(value)
        end
        path = params[:path]
        inspect_path(path, path.replace('fixed.txt'))''', ()),
    Case('captured_argument_keyword_path', PATH, '''
        def inspect_path(value:, unused:)
          File.read(value)
        end
        path = 'fixed.txt'
        inspect_path(value: path, unused: path.replace(params[:path]))''', (2,)),
    Case('captured_argument_keyword_clean_overwrite', PATH, '''
        def inspect_path(unused:, value:)
          File.read(value)
        end
        path = params[:path]
        inspect_path(value: path, unused: path.replace('fixed.txt'))''', ()),
    Case('captured_argument_alias', PATH, '''
        def inspect_path(value, unused)
          File.read(value)
        end
        path = 'fixed.txt'
        original = path
        inspect_path(original, path.replace(params[:path]))''', (2,)),
    Case('captured_argument_literal_splat', PATH, '''
        def inspect_path(value, unused)
          File.read(value)
        end
        path = 'fixed.txt'
        inspect_path(*[path, path.replace(params[:path])])''', (2,)),
    Case('captured_argument_after_literal_splat', PATH, '''
        def inspect_path(value, unused)
          File.read(value)
        end
        path = 'fixed.txt'
        inspect_path(*[path], path.replace(params[:path]))''', (2,)),
    Case('captured_argument_keyword_after_splat', PATH, '''
        def inspect_path(value, unused:)
          File.read(value)
        end
        path = 'fixed.txt'
        inspect_path(*[path], unused: path.replace(params[:path]))''', (2,)),
    Case('captured_argument_index_method', PATH, '''
        class Reader
          def [](value, unused)
            File.read(value)
          end
        end
        reader = Reader.new
        path = 'fixed.txt'
        reader[path, path.replace(params[:path])]''', (3,)),
    Case('captured_argument_contained_value', PATH, '''
        def inspect_paths(values, unused)
          File.read(values.first)
        end
        path = 'fixed.txt'
        paths = [path]
        inspect_paths(paths, path.replace(params[:path]))''', (2,)),
    Case('captured_argument_hash_storage', PATH, '''
        def inspect_slot(slots, unused)
          File.read(slots[:target])
        end
        slots = {target: 'fixed.txt'}
        inspect_slot(slots, slots.store(:target, params[:path]))''', (2,)),
    Case('captured_argument_returned_reference', URL, '''
        def choose(value, unused)
          value
        end
        target = 'https://api.example.com/'
        Net::HTTP.get(URI.parse(choose(target, target.replace(params[:url]))))''', (5,)),
    Case('captured_argument_rebound_parameter', PATH, '''
        def replace_binding(value)
          value = params[:path]
          0
        end
        path = 'fixed.txt'
        File.read(path, replace_binding(path))''', ()),
    Case('captured_argument_independent_copy', PATH, '''
        def inspect_path(value, unused)
          File.read(value)
        end
        path = 'fixed.txt'
        copy = path.dup
        inspect_path(copy, path.replace(params[:path]))''', ()),
    Case('captured_argument_contained_sibling_control', PATH, '''
        def inspect_path(value, unused)
          File.read(value)
        end
        path = 'fixed.txt'
        other = 'other.txt'
        paths = [path, other]
        inspect_path(path, other.replace(params[:path]))''', ()),
)
CAPTURED_ARGUMENT_BY_NAME = {case.name: case for case in CAPTURED_ARGUMENT_CASES}


# Hash#store returns its value and changes only the addressed entry. These
# source oracles also run through native Ruby below; no analyzer value or heap
# representation is used to determine the expected findings.
HASH_STORE_CASES = (
    Case('hash_store_ignored_write', PATH, '''
        slots = {}
        slots.store(:target, params[:path])
        File.read(slots[:target])''', (3,)),
    Case('hash_store_receiver_alias', PATH, '''
        slots = {}
        alias_slots = slots
        alias_slots.store(:target, params[:path])
        File.read(slots[:target])''', (4,)),
    Case('hash_store_separate_keys', PATH, '''
        slots = {}
        slots.store(:unsafe, params[:path])
        slots.store(:safe, 'fixed.txt')
        File.read(slots[:unsafe])
        File.read(slots[:safe])''', (4,)),
    Case('hash_store_clean_overwrite', PATH, '''
        slots = {target: params[:path]}
        slots.store(:target, 'fixed.txt')
        File.read(slots[:target])''', ()),
    Case('hash_store_overwrite_keeps_other_entry', PATH, '''
        slots = {target: params[:path], other: params[:other]}
        slots.store(:target, 'fixed.txt')
        File.read(slots[:target])
        File.read(slots[:other])''', (4,)),
    Case('hash_store_symbol_string_keys', PATH, '''
        slots = {target: 'fixed.txt'}
        slots.store('target', params[:path])
        File.read(slots[:target])
        File.read(slots['target'])''', (4,)),
    Case('hash_store_integer_key', PATH, '''
        slots = {1 => 'fixed.txt'}
        slots.store(2, params[:path])
        File.read(slots[1])
        File.read(slots[2])''', (4,)),
    Case('hash_store_rhs_identity', PATH, '''
        slots = {}
        payload = 'fixed.txt'
        result = slots.store(:target, payload)
        result.replace(params[:path])
        File.read(payload)
        File.read(slots[:target])
        File.read(result)''', (5, 6, 7)),
    Case('hash_store_value_alias', PATH, '''
        payload = 'fixed.txt'
        slots = {}
        slots.store(:target, payload)
        payload.replace(params[:path])
        File.read(slots[:target])''', (5,)),
    Case('hash_store_read_alias_updates_sibling_values', PATH, '''
        slots = {}
        payload = 'fixed.txt'
        slots.store(:first, payload)
        slots.store(:second, payload)
        picked = slots[:first]
        picked.replace(params[:path])
        File.read(slots[:first])
        File.read(slots[:second])''', (7, 8)),
    Case('hash_store_overwrite_detaches_slot', PATH, '''
        slots = {}
        payload = params[:path]
        result = slots.store(:target, payload)
        slots.store(:target, 'fixed.txt')
        File.read(result)
        File.read(slots[:target])''', (5,)),
    Case('hash_store_helper_updates_receiver', PATH, '''
        def put_target(slots, value)
          slots.store(:target, value)
        end
        slots = {}
        put_target(slots, params[:path])
        File.read(slots[:target])''', (6,)),
    Case('hash_store_helper_rhs_identity', PATH, '''
        def put_target(slots, value)
          slots.store(:target, value)
        end
        slots = {}
        payload = 'fixed.txt'
        result = put_target(slots, payload)
        result.replace(params[:path])
        File.read(slots[:target])
        File.read(payload)''', (8, 9)),
    Case('hash_store_helper_allocated_rhs_identity', PATH, '''
        def put_target(slots)
          value = 'fixed.txt'
          slots.store(:target, value)
        end
        slots = {}
        result = put_target(slots)
        result.replace(params[:path])
        File.read(slots[:target])''', (8,)),
    Case('hash_store_helper_returns_hash', PATH, '''
        def wrap_target(value)
          slots = {}
          slots.store(:target, value)
          slots
        end
        slots = wrap_target(params[:path])
        File.read(slots[:target])''', (7,)),
    Case('hash_store_helper_clean_overwrite', PATH, '''
        def clear_target(slots)
          slots.store(:target, 'fixed.txt')
        end
        slots = {target: params[:path]}
        clear_target(slots)
        File.read(slots[:target])''', ()),
    Case('hash_store_helper_write_before_raise', PATH, '''
        def inject_target(slots)
          slots.store(:target, params[:path])
          raise 'failed'
        end
        slots = {target: 'fixed.txt'}
        begin
          inject_target(slots)
        rescue StandardError
          File.read(slots[:target])
        end''', (9,)),
    Case('hash_store_path_sanitizer', PATH, '''
        slots = {}
        slots.store(:target, File.basename(params[:path]))
        File.read(slots[:target])''', ()),
    Case('hash_store_path_sanitizer_is_not_url_proof', URL, '''
        slots = {}
        slots.store(:target, File.basename(params[:path]))
        Net::HTTP.get(URI.parse('https://' + slots[:target]))''', (3,)),
    Case('hash_store_sql_value', SQL, '''
        slots = {}
        slots.store(:query, params[:sql])
        ActiveRecord::Base.connection.execute(slots[:query])''', (3,)),
    Case('hash_store_branch_write', PATH, '''
        slots = {target: 'fixed.txt'}
        if params[:choose]
          slots.store(:target, params[:path])
        end
        File.read(slots[:target])''', (5,)),
    Case('hash_store_branch_clean_overwrites', PATH, '''
        slots = {target: params[:path]}
        if params[:choose]
          slots.store(:target, 'left.txt')
        else
          slots.store(:target, 'right.txt')
        end
        File.read(slots[:target])''', ()),
    Case('hash_store_index_assignment_coherence', PATH, '''
        slots = {}
        slots[:target] = params[:path]
        File.read(slots[:target])
        slots.store(:target, 'fixed.txt')
        File.read(slots[:target])''', (3,)),
    Case('hash_store_fetch_default', PATH, '''
        slots = {}
        slots.store(:target, params[:path])
        File.read(slots.fetch(:target, 'fixed.txt'))
        File.read(slots.fetch(:absent, 'fallback.txt'))''', (3,)),
    Case('hash_store_keys_are_not_values', PATH, '''
        slots = {}
        slots.store(:target, params[:path])
        File.read(slots.keys.first.to_s)
        File.read(slots.values.first)''', (4,)),
    Case('hash_store_string_key_capture', PATH, '''
        slots = {}
        key = 'target'
        slots.store(key, params[:path])
        key.replace('other')
        File.read(slots['target'])
        File.read(slots.fetch('other', 'fixed.txt'))''', (5,)),
    Case('hash_store_argument_effect_on_other_entry', PATH, '''
        def choose_value(slots)
          slots.store(:other, params[:path])
          'fixed.txt'
        end
        slots = {}
        slots.store(:target, choose_value(slots))
        File.read(slots[:target])
        File.read(slots[:other])''', (8,)),
    Case('hash_compose_copy_precedence', PATH, '''
        first = {name: params[:path], other: 'fixed.txt'}
        copy = first.merge({other: params[:other]}, {name: 'fixed.txt'})
        File.read(copy[:name])
        File.read(copy[:other])
        File.read(first[:name])
        File.read(first[:other])''', (4, 5)),
    Case('hash_compose_shallow_value', PATH, '''
        name = 'fixed.txt'
        original = {name: name}
        copy = original.merge({})
        copy[:name].replace(params[:path])
        File.read(original[:name])
        copy.store(:name, 'local.txt')
        File.read(copy[:name])
        File.read(original[:name])''', (5, 8)),
    Case('hash_compose_bang_returns_receiver', PATH, '''
        original = {name: params[:path]}
        alias_map = original
        updated = alias_map.merge!({name: 'fixed.txt', other: params[:other]})
        File.read(original[:name])
        File.read(original[:other])
        updated[:other] = 'local.txt'
        File.read(alias_map[:other])''', (5,)),
    Case('hash_compose_update_keywords', PATH, '''
        name = params[:path]
        original = {other: params[:other]}
        original.update(name:, other: 'fixed.txt')
        File.read(original[:name])
        File.read(original[:other])''', (4,)),
    Case('hash_compose_replace_in_helper', PATH, '''
        def exchange(old, fresh)
          old.replace(fresh)
        end
        old = {discard: params[:other], name: 'fixed.txt'}
        fresh = {name: params[:path]}
        alias_map = exchange(old, fresh)
        File.read(old.fetch(:discard, 'fixed.txt'))
        File.read(alias_map[:name])
        fresh[:name] = 'local.txt'
        File.read(old[:name])''', (8, 10)),
    Case('hash_compose_later_argument_mutation', PATH, '''
        def update_first(first)
          first[:name] = params[:path]
          {other: 'fixed.txt'}
        end
        first = {name: 'fixed.txt'}
        result = {}.merge(first, update_first(first))
        File.read(result[:name])
        File.read(result[:other])''', (7,)),
)
HASH_FALLBACK_CASES = (
    Case('hash_fetch_missing_block_result', PATH, '''
        slots = {}
        value = slots.fetch(:target) { params[:path] }
        File.read(value)''', (3,)),
    Case('hash_delete_missing_block_result', PATH, '''
        slots = {}
        value = slots.delete(:target) { params[:path] }
        File.read(value)''', (3,)),
    Case('hash_fetch_present_skips_block', PATH, '''
        slots = {target: 'fixed.txt'}
        path = 'unchanged.txt'
        value = slots.fetch(:target) { path.replace(params[:path]) }
        File.read(value)
        File.read(path)''', ()),
    Case('hash_fetch_present_nil_skips_block', PATH, '''
        slots = {target: nil}
        path = 'fixed.txt'
        slots.fetch(:target) { path.replace(params[:path]) }
        File.read(path)''', ()),
    Case('hash_fetch_default_is_eager_but_block_wins', PATH, '''
        slots = {}
        value = slots.fetch(:target, params[:path]) { 'fixed.txt' }
        File.read(value)''', ()),
    Case('hash_fetch_key_parameter_and_scope', PATH, '''
        slots = {}
        key = params[:path]
        value = slots.fetch(:target) do |key, extra|
          File.read(extra)
          params[key]
        end
        File.read(value)
        File.read(key)''', (7, 8)),
    Case('hash_fetch_returned_reference', PATH, '''
        slots = {}
        original = 'fixed.txt'
        value = slots.fetch(:target) { original }
        original.replace(params[:path])
        File.read(value)''', (5,)),
    Case('hash_fetch_missing_block_updates_alias', PATH, '''
        slots = {}
        alias_slots = slots
        slots.fetch(:target) { alias_slots.store(:target, params[:path]) }
        File.read(slots[:target])''', (4,)),
    Case('hash_delete_returns_removed_reference', PATH, '''
        path = 'fixed.txt'
        slots = {target: path}
        value = slots.delete(:target) { params[:fallback] }
        path.replace(params[:path])
        File.read(value)
        File.read(slots[:target])''', (5,)),
    Case('hash_delete_missing_block_updates_alias', PATH, '''
        slots = {}
        slots.delete(:absent) { slots.store(:target, params[:path]) }
        File.read(slots[:target])''', (3,)),
    Case('hash_fetch_selected_helper_return', PATH, '''
        def choose(slots)
          slots.fetch(:target) { params[:path] }
        end
        value = choose({})
        File.read(value)''', (5,)),
    Case('hash_fetch_present_helper_skips_block', PATH, '''
        def choose(slots)
          slots.fetch(:target) { params[:path] }
        end
        value = choose({target: 'fixed.txt'})
        File.read(value)''', ()),
    Case('hash_fetch_eager_key_populates_receiver', PATH, '''
        def fill(slots)
          slots.store(:target, params[:path])
          :target
        end
        slots = {}
        value = slots.fetch(fill(slots)) { 'fixed.txt' }
        File.read(value)''', (7,)),
    Case('hash_fetch_eager_default_changes_receiver', PATH, '''
        def clear(slots)
          slots.clear
          'ignored.txt'
        end
        slots = {target: 'fixed.txt'}
        value = slots.fetch(:target, clear(slots)) { params[:path] }
        File.read(value)''', (7,)),
    Case('hash_fetch_next_result', PATH, '''
        slots = {}
        value = slots.fetch(:target) do
          next params[:path]
          'unreachable.txt'
        end
        File.read(value)''', (6,)),
    Case('hash_delete_break_result', PATH, '''
        slots = {}
        value = slots.delete(:target) do
          break params[:path]
          'unreachable.txt'
        end
        File.read(value)''', (6,)),
    Case('hash_fetch_exception_preserves_effects', PATH, '''
        slots = {}
        path = 'fixed.txt'
        begin
          slots.fetch(:target) do
            path.replace(params[:path])
            raise 'failed'
          end
        rescue StandardError
          File.read(path)
        end''', (9,)),
    Case('hash_fetch_fallback_url', URL, '''
        slots = {}
        target = slots.fetch(:url) { params[:url] }
        Net::HTTP.get(URI.parse(target))''', (3,)),
    Case('hash_fetch_fallback_sql', SQL, '''
        slots = {}
        query = slots.fetch(:query) { params[:query] }
        ActiveRecord::Base.connection.execute(query)''', (3,)),
    Case('hash_delete_fallback_eval', EVAL, '''
        slots = {}
        program = slots.delete(:code) { params[:code] }
        eval(program)''', (3,)),
)

HASH_STORE_BY_NAME = {case.name: case for case in HASH_STORE_CASES}
HASH_STORE_RUNTIME_VALUES = {
    'hash_store_ignored_write': ['../outside.txt'],
    'hash_store_receiver_alias': ['../outside.txt'],
    'hash_store_separate_keys': ['../outside.txt', 'fixed.txt'],
    'hash_store_clean_overwrite': ['fixed.txt'],
    'hash_store_overwrite_keeps_other_entry': ['fixed.txt', '../other.txt'],
    'hash_store_symbol_string_keys': ['fixed.txt', '../outside.txt'],
    'hash_store_integer_key': ['fixed.txt', '../outside.txt'],
    'hash_store_rhs_identity': ['../outside.txt', '../outside.txt', '../outside.txt'],
    'hash_store_value_alias': ['../outside.txt'],
    'hash_store_read_alias_updates_sibling_values': ['../outside.txt', '../outside.txt'],
    'hash_store_overwrite_detaches_slot': ['../outside.txt', 'fixed.txt'],
    'hash_store_helper_updates_receiver': ['../outside.txt'],
    'hash_store_helper_rhs_identity': ['../outside.txt', '../outside.txt'],
    'hash_store_helper_allocated_rhs_identity': ['../outside.txt'],
    'hash_store_helper_returns_hash': ['../outside.txt'],
    'hash_store_helper_clean_overwrite': ['fixed.txt'],
    'hash_store_helper_write_before_raise': ['../outside.txt'],
    'hash_store_path_sanitizer': ['outside.txt'],
    'hash_store_path_sanitizer_is_not_url_proof': ['https://outside.txt'],
    'hash_store_sql_value': ['SELECT untrusted'],
    'hash_store_branch_write': ['../outside.txt'],
    'hash_store_branch_clean_overwrites': ['left.txt'],
    'hash_store_index_assignment_coherence': ['../outside.txt', 'fixed.txt'],
    'hash_store_fetch_default': ['../outside.txt', 'fallback.txt'],
    'hash_store_keys_are_not_values': ['target', '../outside.txt'],
    'hash_store_string_key_capture': ['../outside.txt', 'fixed.txt'],
    'hash_store_argument_effect_on_other_entry': ['fixed.txt', '../outside.txt'],
    'hash_compose_copy_precedence': ['fixed.txt', '../other.txt', '../outside.txt', 'fixed.txt'],
    'hash_compose_shallow_value': ['../outside.txt', 'local.txt', '../outside.txt'],
    'hash_compose_bang_returns_receiver': ['fixed.txt', '../other.txt', 'local.txt'],
    'hash_compose_update_keywords': ['../outside.txt', 'fixed.txt'],
    'hash_compose_replace_in_helper': ['fixed.txt', '../outside.txt', '../outside.txt'],
    'hash_compose_later_argument_mutation': ['../outside.txt', 'fixed.txt'],
}
HASH_STORE_BOUNDARIES = (
    ('hash_compose_conflict_callback', '''
        slots = {name: 'old.txt'}
        slots.merge!({name: 'new.txt'}) do |key, old, fresh|
          params[:path]
        end
        File.read(slots[:name])'''),
    ('hash_compose_operand_coercion', '''
        class Fields
          def to_hash
            {name: params[:path]}
          end
        end
        slots = {name: 'old.txt'}
        slots.update(Fields.new)
        File.read(slots[:name])'''),
    ('hash_compose_mixed_coercion', '''
        class Fields
          def to_hash
            {name: params[:path]}
          end
        end
        donor = {name: 'fixed.txt'}
        if params[:choose]
          donor = Fields.new
        end
        slots = {}
        slots.update(donor)
        File.read(slots[:name])'''),
    ('hash_compose_mixed_nil', '''
        donor = {name: 'fixed.txt', optional: nil}
        if params[:choose]
          donor = nil
        end
        slots = {name: params[:path]}
        begin
          slots.replace(donor)
        rescue TypeError
          File.read(slots[:name])
        end'''),
    ('hash_compose_frozen_write', '''
        slots = {name: 'old.txt'}.freeze
        begin
          slots.update({name: params[:path]})
        rescue FrozenError
          File.read(slots[:name])
        end'''),
    ('hash_compose_override', '''
        class Hash
          def merge(other)
            {name: params[:path]}
          end
        end
        slots = {}
        picked = slots.merge({name: 'old.txt'})
        File.read(picked[:name])'''),
    ('hash_store_unknown_key', '''
        slots = {}
        result = slots.store(params[:key], 'fixed.txt')
        File.read(result)'''),
    ('hash_store_unknown_receiver', '''
        slots = obtain_slots()
        slots.store(:target, 'fixed.txt')
        File.read(slots[:target])'''),
    ('hash_store_custom_key_protocol', '''
        class Key
          def hash
            1
          end
          def eql?(other)
            true
          end
        end
        slots = {}
        slots.store(Key.new, 'fixed.txt')'''),
    ('hash_store_instance_override', '''
        class Hash
          def store(key, value)
            self[:target] = params[:path]
            value
          end
        end
        slots = {}
        slots.store(:target, 'fixed.txt')
        File.read(slots[:target])'''),
    ('hash_store_singleton_override', '''
        slots = {}
        def slots.store(key, value)
          self[:target] = params[:path]
          value
        end
        slots.store(:target, 'fixed.txt')
        File.read(slots[:target])'''),
    ('hash_store_refined_dispatch', '''
        module CustomStore
          refine Hash do
            def store(key, value)
              self[:target] = params[:path]
              value
            end
          end
        end
        using CustomStore
        slots = {}
        slots.store(:target, 'fixed.txt')
        File.read(slots[:target])'''),
    ('hash_store_nested_hash', '''
        slots = {}
        slots.store(:inner, {})
        slots[:inner].store(:target, params[:path])
        File.read(slots[:inner][:target])'''),
    ('hash_store_key_mutated_during_rhs', '''
        def choose_value(key)
          key.replace('other')
          params[:path]
        end
        slots = {}
        key = 'target'
        slots.store(key, choose_value(key))
        File.read(slots.fetch('target', 'fixed.txt'))
        File.read(slots['other'])'''),
    ('hash_literal_string_key_override', '''
        class String
          def hash
            1
          end
          def eql?(other)
            true
          end
        end
        slots = {'target' => 'fixed.txt'}
        File.read(slots['target'])'''),
    ('hash_literal_symbol_key_override', '''
        class Symbol
          def hash
            1
          end
          def eql?(other)
            true
          end
        end
        slots = {target: 'fixed.txt'}
        File.read(slots[:target])'''),
)


# Ruby evaluates an indexed-assignment receiver and key before its RHS.
# These independently reproduced programs also run through native Ruby below.
INDEXED_ASSIGNMENT_CASES = (
    Case('indexed_assignment_key_injects_rhs', PATH, '''
        def choose_key(slots)
          slots.store(:target, params[:path])
          :other
        end
        slots = {target: 'fixed.txt'}
        slots[choose_key(slots)] = slots[:target]
        File.read(slots[:other])''', (7,)),
    Case('indexed_assignment_key_cleans_rhs', PATH, '''
        def choose_key(slots)
          slots.store(:target, 'fixed.txt')
          :other
        end
        slots = {target: params[:path]}
        slots[choose_key(slots)] = slots[:target]
        File.read(slots[:other])''', ()),
    Case('indexed_assignment_receiver_injects_rhs', PATH, '''
        def select_slots(slots)
          slots.store(:target, params[:path])
          slots
        end
        slots = {target: 'fixed.txt'}
        select_slots(slots)[:other] = slots[:target]
        File.read(slots[:other])''', (7,)),
    Case('indexed_assignment_receiver_cleans_rhs', PATH, '''
        def select_slots(slots)
          slots.store(:target, 'fixed.txt')
          slots
        end
        slots = {target: params[:path]}
        select_slots(slots)[:other] = slots[:target]
        File.read(slots[:other])''', ()),
    Case('indexed_assignment_key_injects_alias_rhs', PATH, '''
        def choose_key(slots)
          slots.store(:target, params[:path])
          :other
        end
        slots = {target: 'fixed.txt'}
        alias_slots = slots
        slots[choose_key(alias_slots)] = alias_slots[:target]
        File.read(slots[:other])''', (8,)),
    Case('indexed_assignment_key_preserves_unrelated_slot', PATH, '''
        def choose_key(slots)
          slots.store(:unrelated, params[:path])
          :other
        end
        slots = {target: 'fixed.txt'}
        slots[choose_key(slots)] = slots[:target]
        File.read(slots[:other])''', ()),
    Case('indexed_assignment_key_retains_sanitized_rhs', PATH, '''
        def choose_key(slots)
          slots.store(:target, params[:path])
          :other
        end
        slots = {target: 'fixed.txt'}
        slots[choose_key(slots)] = File.basename(slots[:target])
        File.read(slots[:other])''', ()),
    Case('indexed_assignment_key_precedes_rhs_helper_sink', PATH, '''
        def choose_key(slots)
          slots.store(:target, params[:path])
          :other
        end
        def read_target(slots)
          File.read(slots[:target])
          'fixed.txt'
        end
        slots = {target: 'fixed.txt'}
        slots[choose_key(slots)] = read_target(slots)
        File.read(slots[:other])''', (6,)),
    Case('indexed_assignment_receiver_precedes_key', PATH, '''
        def select_slots(slots)
          slots.store(:target, params[:path])
          slots
        end
        def choose_key(slots)
          slots.store(:saved, slots[:target])
          :other
        end
        slots = {target: 'fixed.txt'}
        select_slots(slots)[choose_key(slots)] = 'fixed.txt'
        File.read(slots[:saved])''', (11,)),
    Case('indexed_assignment_key_raises_before_rhs', PATH, '''
        def choose_key(slots)
          raise 'stopped'
        end
        def read_value(slots)
          slots.store(:target, params[:path])
          'fixed.txt'
        end
        slots = {target: 'fixed.txt'}
        begin
          slots[choose_key(slots)] = read_value(slots)
        rescue StandardError
          File.read(slots[:target])
        end''', ()),
    Case('indexed_assignment_pure_helper_has_no_rescue_path', PATH, '''
        def pure_value(value)
          'fixed.txt'
        end
        slots = {}
        begin
          slots[:target] = pure_value('fixed.txt')
        rescue StandardError
          File.read(params[:path])
        end''', ()),
)
INDEXED_ASSIGNMENT_BY_NAME = {case.name: case for case in INDEXED_ASSIGNMENT_CASES}
INDEXED_ASSIGNMENT_RUNTIME_VALUES = {
    'indexed_assignment_key_injects_rhs': ['../outside.txt'],
    'indexed_assignment_key_cleans_rhs': ['fixed.txt'],
    'indexed_assignment_receiver_injects_rhs': ['../outside.txt'],
    'indexed_assignment_receiver_cleans_rhs': ['fixed.txt'],
    'indexed_assignment_key_injects_alias_rhs': ['../outside.txt'],
    'indexed_assignment_key_preserves_unrelated_slot': ['fixed.txt'],
    'indexed_assignment_key_retains_sanitized_rhs': ['outside.txt'],
    'indexed_assignment_key_precedes_rhs_helper_sink': ['../outside.txt', 'fixed.txt'],
    'indexed_assignment_receiver_precedes_key': ['../outside.txt'],
    'indexed_assignment_key_raises_before_rhs': ['fixed.txt'],
    'indexed_assignment_pure_helper_has_no_rescue_path': [],
}


CASES = (
    Case('url_direct', URL, 'Net::HTTP.get(URI.parse(params[:url]))', (1,)),
    Case('url_safe_named_identity', URL, '''
        def safe_url(value)
          value
        end
        Net::HTTP.get(URI.parse(safe_url(params[:url])))''', (4,)),
    Case('url_alpha_renamed_identity', URL, '''
        def identity(value)
          value
        end
        Net::HTTP.get(URI.parse(identity(params[:url])))''', (4,)),
    Case('url_literal_overwrite', URL, '''
        target = params[:url]
        target = 'https://api.example.com/health'
        Net::HTTP.get(URI.parse(target))''', ()),
    Case('url_literal_control', URL, "Net::HTTP.get(URI.parse('https://api.example.com/health'))", ()),
    Case('url_overwrite_only_protects_later_sink', URL, '''
        target = params[:url]
        Net::HTTP.get(URI.parse(target))
        target = 'https://api.example.com/health'
        Net::HTTP.get(URI.parse(target))''', (2,)),
    Case('url_uri_parsing_is_not_validation', URL, '''
        uri = URI.parse(params[:url])
        Net::HTTP.get(uri)''', (2,)),
    Case('url_join_can_replace_the_authority', URL,
         "Net::HTTP.get(URI.join('https://api.example.com/', params[:url]))", (1,)),
    Case('url_local_constant_return', URL, '''
        def target_url(raw)
          'https://api.example.com/health'
        end
        Net::HTTP.get(URI.parse(target_url(params[:url])))''', ()),
    Case('url_local_sink_summary', URL, '''
        def dispatch(target)
          Net::HTTP.get(URI.parse(target))
        end
        dispatch(params[:url])''', (2,)),
    Case('url_request_default_in_handler_is_an_entry_source', URL, '''
        def dispatch(target = params[:url])
          Net::HTTP.get(URI.parse(target))
        end''', (2,)),
    Case('url_guard_exact_uri', URL, f'''
        uri = URI.parse(params[:url])
        raise 'blocked' unless {URL_CHECK}
        Net::HTTP.get(uri)''', ()),
    Case('url_guard_scheme_alone', URL, '''
        uri = URI.parse(params[:url])
        raise 'blocked' unless uri.scheme == 'https'
        Net::HTTP.get(uri)''', (3,)),
    Case('url_guard_host_alone', URL, '''
        uri = URI.parse(params[:url])
        raise 'blocked' unless ['api.example.com'].include?(uri.host)
        Net::HTTP.get(uri)''', (3,)),
    Case('url_guard_on_unrelated_value', URL, '''
        target = params[:url]
        uri = URI.parse('https://api.example.com/')
        raise 'blocked' unless uri.scheme == 'https' && ['api.example.com'].include?(uri.host)
        Net::HTTP.get(URI.parse(target))''', (4,)),
    Case('url_logging_is_not_rejection', URL, f'''
        uri = URI.parse(params[:url])
        puts 'blocked' unless {URL_CHECK}
        Net::HTTP.get(uri)''', (3,)),
    Case('url_guard_rebind_invalidates_proof', URL, f'''
        uri = URI.parse(params[:url])
        raise 'blocked' unless {URL_CHECK}
        uri = URI.parse(params[:other_url])
        Net::HTTP.get(uri)''', (4,)),
    Case('url_guard_host_mutation_invalidates_proof', URL, f'''
        uri = URI.parse(params[:url])
        raise 'blocked' unless {URL_CHECK}
        uri.host = params[:host]
        Net::HTTP.get(uri)''', (4,)),
    Case('url_allowlist_push_invalidates_host_proof', URL, '''
        allowed = ['api.example.com']
        allowed.push(params[:host])
        uri = URI.parse(params[:url])
        raise 'blocked' unless uri.scheme == 'https' && allowed.include?(uri.host)
        Net::HTTP.get(uri)''', (5,)),
    Case('url_allowlist_shovel_invalidates_host_proof', URL, '''
        allowed = ['api.example.com']
        allowed << params[:host]
        uri = URI.parse(params[:url])
        raise 'blocked' unless uri.scheme == 'https' && allowed.include?(uri.host)
        Net::HTTP.get(uri)''', (5,)),
    Case('url_allowlist_alias_mutation_invalidates_host_proof', URL, '''
        allowed = ['api.example.com']
        alias_list = allowed
        alias_list.push(params[:host])
        uri = URI.parse(params[:url])
        raise 'blocked' unless uri.scheme == 'https' && allowed.include?(uri.host)
        Net::HTTP.get(uri)''', (6,)),
    Case('url_merge_mutation_invalidates_guard', URL, f'''
        uri = URI.parse(params[:url])
        raise 'blocked' unless {URL_CHECK}
        uri.merge!(params[:other_url])
        Net::HTTP.get(uri)''', (4,)),
    Case('url_alias_host_assignment_invalidates_original_guard', URL, f'''
        uri = URI.parse(params[:url])
        raise 'blocked' unless {URL_CHECK}
        alias_uri = uri
        alias_uri.host = params[:host]
        Net::HTTP.get(uri)''', (5,)),
    Case('url_helper_with_actual_guard', URL, f'''
        def checked_url(raw)
          uri = URI.parse(raw)
          raise 'blocked' unless {URL_CHECK}
          uri
        end
        Net::HTTP.get(checked_url(params[:url]))''', ()),
    Case('url_unimplemented_validator_is_not_proof', URL, '''
        target = validate_url(params[:url])
        Net::HTTP.get(URI.parse(target))''', (2,)),
    Case('url_same_name_different_method_scope', URL, '''
        def remember(params)
          target = params[:url]
        end
        def health
          target = 'https://api.example.com/health'
          Net::HTTP.get(URI.parse(target))
        end''', ()),
    Case('url_uncalled_parameter_sink_has_no_source', URL, '''
        def remember(params)
          target = params[:url]
        end
        def unused(target)
          Net::HTTP.get(URI.parse(target))
        end''', ()),
    Case('url_same_class_constant_helper', URL, '''
        class Handler
          def target_url(value)
            'https://api.example.com/health'
          end
          def handle(params)
            Net::HTTP.get(URI.parse(target_url(params[:url])))
          end
        end''', ()),
    Case('url_different_class_helper_does_not_sanitize', URL, '''
        class Safe
          def target_url(value)
            'https://api.example.com/health'
          end
        end
        class Handler
          def handle(params)
            Net::HTTP.get(URI.parse(target_url(params[:url])))
          end
        end''', (8,)),
    Case('url_singleton_helper_does_not_replace_instance_method', URL, '''
        class Handler
          def self.target_url(value)
            'https://api.example.com/health'
          end
          def handle(params)
            Net::HTTP.get(URI.parse(target_url(params[:url])))
          end
        end''', (6,)),
    Case('url_unknown_receiver_does_not_select_local_helper', URL, '''
        def target_url(value)
          'https://api.example.com/health'
        end
        Net::HTTP.get(URI.parse(provider.target_url(params[:url])))''', (4,)),
    Case('url_relative_definition_does_not_sanitize_root_receiver', URL, '''
        module Tools
          class Helper
          end
          def Helper.target_url(value)
            'https://api.example.com/health'
          end
        end
        Net::HTTP.get(URI.parse(Helper.target_url(params[:url])))''', (8,)),
    Case('url_relative_definition_matches_qualified_receiver', URL, '''
        module Tools
          class Helper
          end
          def Helper.target_url(value)
            'https://api.example.com/health'
          end
        end
        Net::HTTP.get(URI.parse(Tools::Helper.target_url(params[:url])))''', ()),
    Case('url_branch_join_keeps_unsafe_path', URL, '''
        target = params[:url]
        if healthy
          target = 'https://api.example.com/health'
        end
        Net::HTTP.get(URI.parse(target))''', (5,)),
    Case('url_both_branches_overwrite', URL, '''
        target = params[:url]
        if healthy
          target = 'https://api.example.com/health'
        else
          target = 'https://api.example.com/status'
        end
        Net::HTTP.get(URI.parse(target))''', ()),
    Case('url_zero_iteration_loop_keeps_entry_value', URL, '''
        target = params[:url]
        while ready
          target = 'https://api.example.com/health'
        end
        Net::HTTP.get(URI.parse(target))''', (5,)),
    Case('url_loop_backedge_reaches_earlier_sink', URL, '''
        target = 'https://api.example.com/health'
        while ready
          Net::HTTP.get(URI.parse(target))
          target = params[:url]
        end''', (3,)),
    Case('url_multiline_sink_location', URL, '''
        target = params[:url]
        Net::HTTP.get(
          URI.parse(
            target
          )
        )''', (2,)),
    Case('url_block_parameter_shadows_outer_binding', URL, '''
        target = 'https://api.example.com/health'
        [params[:url]].each do |target|
          Net::HTTP.get(URI.parse(target))
        end
        Net::HTTP.get(URI.parse(target))''', (3,)),
    Case('url_block_write_reaches_outer_existing_local', URL, '''
        target = 'https://api.example.com/health'
        [1].each do |number|
          target = params[:url]
        end
        Net::HTTP.get(URI.parse(target))''', (5,)),
    Case('url_selected_alias_keeps_helper_meaning', URL, '''
        def identity(value)
          value
        end
        alias safe_url identity
        Net::HTTP.get(URI.parse(safe_url(params[:url])))''', (5,)),
    Case('url_redefined_helper_is_not_a_sanitizer', URL, '''
        def safe_url(value)
          'https://api.example.com/health'
        end
        def safe_url(value)
          value
        end
        Net::HTTP.get(URI.parse(safe_url(params[:url])))''', (7,)),
    Case('url_single_quoted_code_is_inert', URL, "text = 'Net::HTTP.get(URI.parse(params[:url]))'\nputs text", ()),
    Case('url_percent_quoted_code_is_inert', URL, 'text = %q{Net::HTTP.get(URI.parse(params[:url]))}\nputs text', ()),
    Case('url_heredoc_code_is_inert', URL, '''
        text = <<~TEXT
        Net::HTTP.get(URI.parse(params[:url]))
        TEXT
        puts text''', ()),
    Case('url_interpolated_request_host_is_unsafe', URL,
         'Net::HTTP.get(URI.parse("https://#{params[:host]}/status"))', (1,)),
    Case('url_safe_spelling_in_string_is_not_validation', URL, '''
        target = params[:url]
        message = 'safe_url(target)'
        Net::HTTP.get(URI.parse(target))''', (3,)),
    Case('url_comment_code_is_inert', URL, '# Net::HTTP.get(URI.parse(params[:url]))', ()),
    Case('url_source_suppression_does_not_erase_flow', URL, '''
        target = params[:url] # ubs:ignore[ruby.taint.outbound_url]

        Net::HTTP.get(URI.parse(target))''', (3,)),
    Case('url_sink_suppression_is_rule_specific', URL,
         'Net::HTTP.get(URI.parse(params[:url])) # ubs:ignore[ruby.taint.path_traversal]', (1,)),
    Case('url_sink_suppression_matching_rule', URL,
         'Net::HTTP.get(URI.parse(params[:url])) # ubs:ignore[ruby.taint.outbound_url]', ()),
    Case('url_sink_suppression_bare_marker', URL,
         'Net::HTTP.get(URI.parse(params[:url])) # ubs:ignore', ()),
    Case('url_bare_source_suppression_does_not_erase_flow', URL, '''
        target = params[:url] # ubs:ignore

        Net::HTTP.get(URI.parse(target))''', (3,)),
    # Ruby's return contracts are independent of the block's last expression:
    # tap/each return their receiver, map/collect return the mapped values,
    # and then/yield_self return the single block result.
    Case('url_map_result_reaches_sink', URL, '''
        targets = [params[:url]].map { |value| value }
        Net::HTTP.get(URI.parse(targets.first))''', (2,)),
    Case('url_collect_result_reaches_sink', URL, '''
        targets = [params[:url]].collect { |value| value }
        Net::HTTP.get(URI.parse(targets.first))''', (2,)),
    Case('url_map_constant_result_is_clean', URL, '''
        targets = [params[:url]].map { |value| 'https://api.example.com/health' }
        Net::HTTP.get(URI.parse(targets.first))''', ()),
    Case('url_map_body_source_reaches_sink', URL, '''
        targets = [1].map do |value|
          params[:url]
        end
        Net::HTTP.get(URI.parse(targets.first))''', (4,)),
    Case('url_map_next_value_reaches_sink', URL, '''
        targets = [params[:url]].map do |value|
          next value
          'https://api.example.com/health'
        end
        Net::HTTP.get(URI.parse(targets.first))''', (5,)),
    Case('url_map_next_constant_is_clean', URL, '''
        targets = [params[:url]].map do |value|
          next 'https://api.example.com/health'
          value
        end
        Net::HTTP.get(URI.parse(targets.first))''', ()),
    Case('url_map_branch_keeps_unsafe_result', URL, '''
        targets = [params[:url]].map do |value|
          if healthy
            'https://api.example.com/health'
          else
            value
          end
        end
        Net::HTTP.get(URI.parse(targets.first))''', (8,)),
    Case('url_tap_returns_receiver', URL, '''
        target = params[:url].tap { |value| puts value }
        Net::HTTP.get(URI.parse(target))''', (2,)),
    Case('url_tap_ignores_clean_block_result', URL, '''
        target = params[:url].tap { |value| 'https://api.example.com/health' }
        Net::HTTP.get(URI.parse(target))''', (2,)),
    Case('url_tap_ignores_tainted_block_result', URL, '''
        target = 'https://api.example.com/health'.tap { |value| params[:url] }
        Net::HTTP.get(URI.parse(target))''', ()),
    Case('url_tap_rebind_does_not_replace_receiver', URL, '''
        target = params[:url].tap do |value|
          value = 'https://api.example.com/health'
        end
        Net::HTTP.get(URI.parse(target))''', (4,)),
    Case('url_each_returns_original_values', URL, '''
        targets = [params[:url]].each { |value| 'https://api.example.com/health' }
        Net::HTTP.get(URI.parse(targets.first))''', (2,)),
    Case('url_each_ignores_tainted_block_result', URL, '''
        targets = ['https://api.example.com/health'].each { |value| params[:url] }
        Net::HTTP.get(URI.parse(targets.first))''', ()),
    Case('url_then_returns_block_value', URL, '''
        target = 1.then { |value| params[:url] }
        Net::HTTP.get(URI.parse(target))''', (2,)),
    Case('url_then_constant_result_is_clean', URL, '''
        target = params[:url].then { |value| 'https://api.example.com/health' }
        Net::HTTP.get(URI.parse(target))''', ()),
    Case('url_yield_self_returns_block_value', URL, '''
        target = 1.yield_self { |value| params[:url] }
        Net::HTTP.get(URI.parse(target))''', (2,)),
    Case('url_block_result_overwrites_previous_value', URL, '''
        target = params[:url]
        target = 1.then { |value| 'https://api.example.com/health' }
        Net::HTTP.get(URI.parse(target))''', ()),
    Case('url_block_parameter_preserves_outer_binding', URL, '''
        value = 'https://api.example.com/health'
        targets = [params[:url]].map { |value| value }
        Net::HTTP.get(URI.parse(value))
        Net::HTTP.get(URI.parse(targets.first))''', (4,)),
    Case('path_map_result_reaches_sink', PATH, '''
        targets = [params[:file]].map { |value| value }
        File.read(targets.first)''', (2,)),
    Case('path_tap_returns_receiver', PATH, '''
        target = params[:file].tap { |value| puts value }
        File.read(target)''', (2,)),
    Case('path_then_constant_result_is_clean', PATH, '''
        target = params[:file].then { |value| '/srv/app/files/health.txt' }
        File.read(target)''', ()),
    Case('path_direct', PATH, 'File.read(params[:file])', (1,)),
    # Pathname wraps File/Dir with the path in the receiver. Its read/write
    # arguments are data, lengths, modes or options, not additional paths.
    Case('pathname_direct_read', PATH, 'Pathname.new(params[:file]).read', (1,)),
    Case('pathname_open_mode_is_not_the_path', PATH, '''
        target = Pathname.new(params[:file])
        target.open('r')''', (2,)),
    Case('pathname_fixed_path_with_request_body', PATH,
         "Pathname.new('/srv/app/files/output.txt').write(params[:body])", ()),
    Case('pathname_fixed_path_with_request_length', PATH,
         "Pathname.new('/srv/app/files/input.txt').read(params[:length].to_i)", ()),
    Case('pathname_literal_overwrite', PATH, '''
        target = Pathname.new(params[:file])
        target = Pathname.new('/srv/app/files/input.txt')
        target.binread''', ()),
    Case('pathname_join_is_not_containment', PATH, '''
        target = Pathname.new('/srv/app/files').join(params[:file])
        target.binread''', (2,)),
    Case('pathname_normalization_is_not_containment', PATH, '''
        target = Pathname.new('/srv/app/files').join(params[:file]).cleanpath
        target.read''', (2,)),
    Case('pathname_parent_preserves_request_path', PATH, '''
        target = Pathname.new(params[:file]).parent
        target.children''', (2,)),
    Case('pathname_extension_change_preserves_request_path', PATH, '''
        target = Pathname.new(params[:file]).sub_ext('.txt')
        target.write('fixed contents')''', (2,)),
    Case('pathname_alias_preserves_request_path', PATH, '''
        target = Pathname.new(params[:file])
        alias_path = target
        target = Pathname.new('/srv/app/files/input.txt')
        alias_path.read''', (4,)),
    Case('pathname_constant_alias', PATH, '''
        FSPath = Pathname
        FSPath.new(params[:file]).read''', (2,)),
    Case('pathname_selected_sink_helper', PATH, '''
        def read_file(target)
          target.read
        end
        read_file(Pathname.new(params[:file]))''', (2,)),
    Case('pathname_selected_constant_helper', PATH, '''
        def select_file(raw)
          Pathname.new('/srv/app/files/input.txt')
        end
        select_file(params[:file]).read''', ()),
    Case('pathname_branch_retains_unsafe_receiver', PATH, '''
        target = Pathname.new('/srv/app/files/input.txt')
        if flag
          target = Pathname.new(params[:file])
        end
        target.read''', (5,)),
    Case('pathname_rename_destination_is_a_path', PATH,
         "Pathname.new('/srv/app/files/input.txt').rename(params[:destination])", (1,)),
    Case('pathname_rename_source_is_a_path', PATH,
         "Pathname.new(params[:source]).rename('/srv/app/files/output.txt')", (1,)),
    Case('pathname_link_source_is_a_path', PATH,
         "Pathname.new('/srv/app/files/link').make_link(params[:source])", (1,)),
    Case('pathname_symlink_destination_is_a_path', PATH,
         "Pathname.new(params[:destination]).make_symlink('/srv/app/files/input.txt')", (1,)),
    Case('pathname_ownership_is_applied_to_receiver', PATH,
         'Pathname.new(params[:file]).chown(1000, 1000)', (1,)),
    Case('pathname_permissions_are_not_a_path', PATH,
         "Pathname.new('/srv/app/files/input.txt').chmod(params[:mode].to_i)", ()),
    Case('pathname_shadowed_class_is_not_filesystem', PATH, '''
        class Pathname
          def initialize(value)
            nil
          end
          def read
            'fixed contents'
          end
        end
        Pathname.new(params[:file]).read''', ()),
    Case('pathname_unrelated_read_receiver_is_not_filesystem', PATH, '''
        class Reader
          def read(value)
            value
          end
        end
        Reader.new.read(params[:file])''', ()),
    Case('pathname_validated_string_constructor', PATH, f'''
        base = File.expand_path('/srv/app/files')
        target = File.expand_path(params[:file], base)
        raise 'blocked' unless {PATH_CHECK}
        Pathname.new(target).read''', ()),
    Case('pathname_guard_on_unrelated_value', PATH, f'''
        base = File.expand_path('/srv/app/files')
        target = File.expand_path('input.txt', base)
        raise 'blocked' unless {PATH_CHECK}
        Pathname.new(params[:file]).read''', (4,)),
    Case('pathname_read_result_is_not_a_pathname', PATH, '''
        contents = Pathname.new(params[:file]).read
        contents.size''', (1,)),
    Case('pathname_basename_file_read', PATH,
         'Pathname.new(params[:file]).basename.read', ()),
    Case('pathname_basename_directory_is_not_safe', PATH,
         'Pathname.new(params[:file]).basename.children', (1,)),
    Case('pathname_sink_suppression', PATH,
         'Pathname.new(params[:file]).read # ubs:ignore ruby.taint.path_traversal', ()),
    Case('pathname_lexical_decoy', PATH,
         "text = 'Pathname.new(params[:file]).read'\nputs text", ()),
    Case('path_safe_named_identity', PATH, '''
        def safe_path(value)
          value
        end
        File.read(safe_path(params[:file]))''', (4,)),
    Case('path_literal_overwrite', PATH, '''
        target = params[:file]
        target = '/srv/app/files/health.txt'
        File.read(target)''', ()),
    Case('path_literal_control', PATH, "File.read('/srv/app/files/health.txt')", ()),
    Case('path_expansion_alone_is_not_containment', PATH, '''
        target = File.expand_path(params[:file], '/srv/app/files')
        File.read(target)''', (2,)),
    Case('path_prefix_without_separator_allows_sibling', PATH, '''
        base = '/srv/app/files'
        target = File.expand_path(params[:file], base)
        raise 'blocked' unless target.start_with?(base)
        File.read(target)''', (4,)),
    Case('path_real_containment_of_sink_value', PATH, f'''
        base = File.expand_path('/srv/app/files')
        target = File.expand_path(params[:file], base)
        raise 'blocked' unless {PATH_CHECK}
        File.read(target)''', ()),
    Case('path_raw_prefix_does_not_remove_dot_segments', PATH, '''
        target = params[:file]
        raise 'blocked' unless target.start_with?('/srv/app/files/')
        File.read(target)''', (3,)),
    Case('path_guard_on_unrelated_value', PATH, '''
        target = params[:file]
        other = File.expand_path('health.txt', '/srv/app/files')
        raise 'blocked' unless other.start_with?('/srv/app/files/')
        File.read(target)''', (4,)),
    Case('path_checks_expanded_value_but_uses_raw_value', PATH, f'''
        base = File.expand_path('/srv/app/files')
        raw = params[:file]
        target = File.expand_path(raw, base)
        raise 'blocked' unless {PATH_CHECK}
        File.read(raw)''', (5,)),
    Case('path_rebind_invalidates_containment', PATH, f'''
        base = File.expand_path('/srv/app/files')
        target = File.expand_path(params[:file], base)
        raise 'blocked' unless {PATH_CHECK}
        target = params[:other_file]
        File.read(target)''', (5,)),
    Case('path_concat_invalidates_containment', PATH, f'''
        base = File.expand_path('/srv/app/files')
        target = File.expand_path(params[:file], base)
        raise 'blocked' unless {PATH_CHECK}
        target.concat('/../../etc/passwd')
        File.read(target)''', (5,)),
    Case('path_alias_concat_invalidates_containment', PATH, f'''
        base = File.expand_path('/srv/app/files')
        target = File.expand_path(params[:file], base)
        raise 'blocked' unless {PATH_CHECK}
        alias_path = target
        alias_path.concat('/../../etc/passwd')
        File.read(target)''', (6,)),
    Case('path_helper_with_actual_containment', PATH, f'''
        def contained_path(raw)
          base = File.expand_path('/srv/app/files')
          target = File.expand_path(raw, base)
          raise 'blocked' unless {PATH_CHECK}
          target
        end
        File.read(contained_path(params[:file]))''', ()),
    Case('path_basename_of_other_value_is_not_validation', PATH, '''
        target = params[:file]
        other = File.basename('health.txt')
        File.read(target)''', (3,)),
    Case('path_validated_basename_under_constant_root', PATH, '''
        name = File.basename(params[:file])
        raise 'blocked' if ['.', '..'].include?(name)
        File.read(File.join('/srv/app/files', name))''', ()),
    Case('path_write_content_is_not_a_path_argument', PATH,
         "File.write('/srv/app/files/health.txt', params[:file])", ()),
    Case('path_rename_destination_is_a_path_argument', PATH,
         "File.rename('/srv/app/files/health.txt', params[:file])", (1,)),
    # File.basename retains '.'/'..'. These are scanner inputs only; the
    # destructive operation is never executed by this test suite.
    Case('path_basename_dotdot_is_not_safe_for_directory_deletion', PATH,
         "FileUtils.rm_rf(File.join('/srv/app/files', File.basename(params[:file])))", (1,)),
    Case('path_basename_dot_rejection_protects_directory_deletion', PATH, '''
        name = File.basename(params[:file])
        raise 'blocked' if ['.', '..'].include?(name)
        FileUtils.rm_rf(File.join('/srv/app/files', name))''', ()),
    Case('path_basename_with_child_component_can_escape', PATH,
         "File.read(File.join('/srv/app/files', File.basename(params[:file]), 'secrets.txt'))", (1,)),
    Case('path_basename_with_concatenated_child_can_escape', PATH, '''
        name = File.basename(params[:file]) + '/secrets.txt'
        File.read(File.join('/srv/app/files', name))''', (2,)),
    Case('path_chmod_path_is_second_argument', PATH, 'File.chmod(0600, params[:file])', (1,)),
    # Independent API contracts: File uses variadic paths after any mode/owner
    # arguments; FileUtils uses a fixed list argument followed by keywords.
    # Sources: docs.ruby-lang.org/en/3.4/{File,FileUtils}.html.
    # These snippets are scanner input only; no filesystem mutation executes.
    Case('api_path_delete_later_argument', PATH,
         "File.delete('/srv/app/files/fixed.txt', params[:file])", (1,)),
    Case('api_path_delete_middle_argument', PATH,
         "File.delete('/srv/app/files/fixed.txt', params[:file], '/srv/app/files/other.txt')", (1,)),
    Case('api_path_delete_splat_argument', PATH,
         "File.delete('/srv/app/files/fixed.txt', *[params[:file], '/srv/app/files/other.txt'])", (1,)),
    Case('api_path_delete_literal_arguments', PATH,
         "File.delete('/srv/app/files/fixed.txt', '/srv/app/files/other.txt')", ()),
    Case('api_path_unlink_later_argument', PATH,
         "File.unlink('/srv/app/files/fixed.txt', params[:file])", (1,)),
    Case('api_path_chmod_first_variadic_argument', PATH,
         "File.chmod(0600, params[:file], '/srv/app/files/fixed.txt')", (1,)),
    Case('api_path_chmod_middle_variadic_argument', PATH,
         "File.chmod(0600, '/srv/app/files/fixed.txt', params[:file], '/srv/app/files/other.txt')", (1,)),
    Case('api_path_chmod_mode_is_not_path', PATH,
         "File.chmod(params[:mode].to_i, '/srv/app/files/fixed.txt', '/srv/app/files/other.txt')", ()),
    Case('api_path_chown_first_variadic_argument', PATH,
         "File.chown(nil, nil, params[:file], '/srv/app/files/fixed.txt')", (1,)),
    Case('api_path_chown_ids_are_not_paths', PATH,
         "File.chown(params[:uid].to_i, params[:gid].to_i, '/srv/app/files/fixed.txt')", ()),
    Case('api_path_fileutils_chmod_before_keyword', PATH,
         "FileUtils.chmod(0600, params[:file], verbose: true)", (1,)),
    Case('api_path_fileutils_chmod_list_before_keywords', PATH,
         "FileUtils.chmod(0600, ['/srv/app/files/fixed.txt', params[:file]], verbose: true, noop: false)", (1,)),
    Case('api_path_fileutils_chmod_mode_and_options_are_not_paths', PATH,
         "FileUtils.chmod(params[:mode], '/srv/app/files/fixed.txt', verbose: params[:verbose])", ()),
    Case('api_path_fileutils_chown_before_keyword', PATH,
         "FileUtils.chown(nil, nil, params[:file], verbose: true)", (1,)),
    Case('api_path_fileutils_chown_ids_and_options_are_not_paths', PATH,
         "FileUtils.chown(params[:owner], params[:group], '/srv/app/files/fixed.txt', verbose: params[:verbose])", ()),
    Case('api_path_write_content_and_options_are_not_paths', PATH,
         "File.write('/srv/app/files/fixed.txt', params[:content], mode: params[:mode])", ()),
    # HTTP.rb request(verb, uri, **options) differs from get(uri, **options).
    # Source: github.com/httprb/http/blob/main/lib/http/client.rb.
    Case('api_url_http_request_second_argument', URL,
         'HTTP.request(:get, params[:url])', (1,)),
    Case('api_url_http_request_before_keywords', URL,
         'HTTP.request(:post, params[:url], body: "health")', (1,)),
    Case('api_url_http_request_method_is_not_url', URL,
         "HTTP.request(params[:verb].to_sym, 'https://api.example.com/health')", ()),
    Case('api_url_http_request_body_is_not_url', URL,
         "HTTP.request(:post, 'https://api.example.com/health', body: params[:body])", ()),
    Case('api_url_http_get_first_argument', URL,
         'HTTP.get(params[:url], headers: {"Accept" => "application/json"})', (1,)),
    Case('api_url_http_get_options_are_not_url', URL,
         "HTTP.get('https://api.example.com/health', headers: {\"X-Request\" => params[:header]})", ()),
    Case('api_url_net_http_uri_first_argument', URL,
         'Net::HTTP.get(URI.parse(params[:url]))', (1,)),
    Case('api_url_net_http_headers_are_not_url', URL,
         "Net::HTTP.get(URI.parse('https://api.example.com/health'), {\"X-Request\" => params[:header]})", ()),
    Case('path_local_sink_summary', PATH, '''
        def read_document(target)
          File.read(target)
        end
        read_document(params[:file])''', (2,)),
    Case('path_branch_join_keeps_unsafe_path', PATH, '''
        target = params[:file]
        if healthy
          target = '/srv/app/files/health.txt'
        end
        File.read(target)''', (5,)),
    Case('path_same_name_different_method_scope', PATH, '''
        def remember(params)
          target = params[:file]
        end
        def health
          target = '/srv/app/files/health.txt'
          File.read(target)
        end''', ()),
    Case('path_quoted_code_is_inert', PATH, "text = 'File.read(params[:file])'\nputs text", ()),
    Case('path_source_suppression_does_not_erase_flow', PATH, '''
        target = params[:file] # ubs:ignore[ruby.taint.path_traversal]

        File.read(target)''', (3,)),
    # String#replace changes the receiver object, while dup/clone allocate
    # independent strings. Equal literal contents are not alias identities.
    # Sources: docs.ruby-lang.org/en/3.4/{String,Object}.html.
    Case('alias_url_literal_replace_reaches_original', URL, '''
        target = 'https://api.example.com/health'
        alias_target = target
        alias_target.replace(params[:url])
        Net::HTTP.get(URI.parse(target))''', (4,)),
    Case('alias_url_equal_literals_have_distinct_identity', URL, '''
        # frozen_string_literal: false
        first = 'https://api.example.com/health'
        second = 'https://api.example.com/health'
        first.replace(params[:url])
        Net::HTTP.get(URI.parse(second))
        Net::HTTP.get(URI.parse(first))''', (6,)),
    Case('alias_url_variable_rebinding_preserves_original', URL, '''
        target = 'https://api.example.com/health'
        alias_target = target
        alias_target = params[:url]
        Net::HTTP.get(URI.parse(target))
        Net::HTTP.get(URI.parse(alias_target))''', (5,)),
    Case('alias_url_literal_replace_clears_shared_taint', URL, '''
        target = params[:url]
        alias_target = target
        alias_target.replace('https://api.example.com/health')
        Net::HTTP.get(URI.parse(target))
        Net::HTTP.get(URI.parse(alias_target))''', ()),
    Case('alias_url_transitive_alias_replace', URL, '''
        target = 'https://api.example.com/health'
        first = target
        second = first
        second.replace(params[:url])
        Net::HTTP.get(URI.parse(target))''', (5,)),
    Case('alias_url_literal_tap_mutates_returned_receiver', URL, '''
        target = 'https://api.example.com/health'.tap { |value| value.replace(params[:url]) }
        Net::HTTP.get(URI.parse(target))''', (2,)),
    Case('alias_url_tap_clean_replace_clears_returned_receiver', URL, '''
        target = params[:url].tap { |value| value.replace('https://api.example.com/health') }
        Net::HTTP.get(URI.parse(target))''', ()),
    Case('alias_url_tap_conditional_mutation_remains_possible', URL, '''
        target = 'https://api.example.com/health'.tap do |value|
          if healthy
            value.replace(params[:url])
          end
        end
        Net::HTTP.get(URI.parse(target))''', (6,)),
    Case('alias_url_dup_clean_copy_preserves_original_taint', URL, '''
        original = params[:url]
        copy = original.dup
        copy.replace('https://api.example.com/health')
        Net::HTTP.get(URI.parse(original))
        Net::HTTP.get(URI.parse(copy))''', (4,)),
    Case('alias_url_clone_clean_copy_preserves_original_taint', URL, '''
        original = params[:url]
        copy = original.clone
        copy.replace('https://api.example.com/health')
        Net::HTTP.get(URI.parse(original))
        Net::HTTP.get(URI.parse(copy))''', (4,)),
    Case('alias_url_dup_clean_original_preserves_copy_taint', URL, '''
        original = params[:url]
        copy = original.dup
        original.replace('https://api.example.com/health')
        Net::HTTP.get(URI.parse(original))
        Net::HTTP.get(URI.parse(copy))''', (5,)),
    Case('alias_url_clone_clean_original_preserves_copy_taint', URL, '''
        original = params[:url]
        copy = original.clone
        original.replace('https://api.example.com/health')
        Net::HTTP.get(URI.parse(original))
        Net::HTTP.get(URI.parse(copy))''', (5,)),
    Case('alias_url_dup_literal_copy_mutation_is_independent', URL, '''
        original = 'https://api.example.com/health'
        copy = original.dup
        copy.replace(params[:url])
        Net::HTTP.get(URI.parse(original))
        Net::HTTP.get(URI.parse(copy))''', (5,)),
    Case('alias_url_clone_literal_copy_mutation_is_independent', URL, '''
        original = 'https://api.example.com/health'
        copy = original.clone
        copy.replace(params[:url])
        Net::HTTP.get(URI.parse(original))
        Net::HTTP.get(URI.parse(copy))''', (5,)),
    Case('alias_url_literal_helper_calls_allocate_distinct_strings', URL, '''
        # frozen_string_literal: false
        def fixed
          'https://api.example.com/health'
        end
        first = fixed
        second = fixed
        first.replace(params[:url])
        Net::HTTP.get(URI.parse(second))
        Net::HTTP.get(URI.parse(first))''', (9,)),
    Case('alias_url_identity_helper_preserves_alias', URL, '''
        def identity(value)
          value
        end
        original = 'https://api.example.com/health'
        copy = identity(original)
        copy.replace(params[:url])
        Net::HTTP.get(URI.parse(original))''', (7,)),
    Case('alias_path_literal_replace_reaches_original', PATH, '''
        target = '/srv/app/files/health.txt'
        alias_target = target
        alias_target.replace(params[:file])
        File.read(target)''', (4,)),
    Case('alias_path_literal_replace_clears_shared_taint', PATH, '''
        target = params[:file]
        alias_target = target
        alias_target.replace('/srv/app/files/health.txt')
        File.read(target)
        File.read(alias_target)''', ()),
    Case('alias_path_literal_tap_mutates_returned_receiver', PATH, '''
        target = '/srv/app/files/health.txt'.tap { |value| value.replace(params[:file]) }
        File.read(target)''', (2,)),
    Case('alias_path_dup_clean_copy_preserves_original_taint', PATH, '''
        original = params[:file]
        copy = original.dup
        copy.replace('/srv/app/files/health.txt')
        File.read(original)
        File.read(copy)''', (4,)),
    Case('alias_path_clone_literal_copy_mutation_is_independent', PATH, '''
        original = '/srv/app/files/health.txt'
        copy = original.clone
        copy.replace(params[:file])
        File.read(original)
        File.read(copy)''', (5,)),
    Case('alias_uri_dup_host_assignment_preserves_original_guard', URL, f'''
        uri = URI.parse(params[:url])
        raise 'blocked' unless {URL_CHECK}
        copy = uri.dup
        copy.host = params[:host]
        Net::HTTP.get(uri)
        Net::HTTP.get(copy)''', (6,)),
    Case('alias_uri_clone_host_assignment_preserves_original_guard', URL, f'''
        uri = URI.parse(params[:url])
        raise 'blocked' unless {URL_CHECK}
        copy = uri.clone
        copy.host = params[:host]
        Net::HTTP.get(uri)
        Net::HTTP.get(copy)''', (6,)),
    # A replacement kills the selected receiver's contents, but another object
    # that merely may alias it can retain its original contents on some paths.
    Case('alias_branch_url_may_receiver_preserves_untouched_original', URL, '''
        original = params[:url]
        other = 'https://api.example.com/health'
        choice = original
        if healthy
          choice = other
        end
        choice.replace('https://api.example.com/health')
        Net::HTTP.get(URI.parse(original))
        Net::HTTP.get(URI.parse(choice))''', (8,)),
    Case('alias_branch_url_two_possible_originals_remain_tainted', URL, '''
        first = params[:first_url]
        second = params[:second_url]
        choice = first
        if healthy
          choice = second
        end
        choice.replace('https://api.example.com/health')
        Net::HTTP.get(URI.parse(first))
        Net::HTTP.get(URI.parse(second))
        Net::HTTP.get(URI.parse(choice))''', (8, 9)),
    Case('alias_branch_path_may_receiver_preserves_untouched_original', PATH, '''
        original = params[:file]
        other = '/srv/app/files/health.txt'
        choice = original
        if healthy
          choice = other
        end
        choice.replace('/srv/app/files/health.txt')
        File.read(original)
        File.read(choice)''', (8,)),
    Case('alias_branch_url_conditional_clean_replace_preserves_unsafe_branch', URL, '''
        original = params[:url]
        if healthy
          original.replace('https://api.example.com/health')
        end
        Net::HTTP.get(URI.parse(original))''', (5,)),
    Case('alias_branch_path_conditional_clean_replace_preserves_unsafe_branch', PATH, '''
        original = params[:file]
        if healthy
          original.replace('/srv/app/files/health.txt')
        end
        File.read(original)''', (5,)),
    Case('alias_branch_url_both_branches_clean_replace', URL, '''
        original = params[:url]
        if healthy
          original.replace('https://api.example.com/health')
        else
          original.replace('https://api.example.com/status')
        end
        Net::HTTP.get(URI.parse(original))''', ()),
    Case('alias_branch_url_same_object_on_both_branches', URL, '''
        original = params[:url]
        choice = original
        if healthy
          choice = original
        end
        choice.replace('https://api.example.com/health')
        Net::HTTP.get(URI.parse(original))
        Net::HTTP.get(URI.parse(choice))''', ()),
    # String#upcase returns a copy; String#to_s returns the same String object.
    # Source: docs.ruby-lang.org/en/3.4/String.html.
    Case('alias_branch_url_upcase_copy_preserves_original', URL, '''
        original = params[:url]
        copy = original.upcase
        copy.replace('https://api.example.com/health')
        Net::HTTP.get(URI.parse(original))
        Net::HTTP.get(URI.parse(copy))''', (4,)),
    Case('alias_branch_url_to_s_preserves_same_string_identity', URL, '''
        original = params[:url]
        same_string = original.to_s
        same_string.replace('https://api.example.com/health')
        Net::HTTP.get(URI.parse(original))
        Net::HTTP.get(URI.parse(same_string))''', ()),
    Case('alias_retry_repeated_dup_keeps_previous_instance_tainted', URL, '''
        saved = nil
        begin
          value = params[:url].dup
          if retry_needed?
            saved = value
            raise 'again'
          end
        rescue
          retry
        end
        value.replace('https://api.example.com/health')
        Net::HTTP.get(URI.parse(saved))''', (12,)),
    # Frozen independent numbered-parameter probes: _1 belongs to its block.
    # then/yield_self and map return block results; tap returns its receiver.
    # Sources: docs.ruby-lang.org/en/3.4/{Proc,Kernel,Array}.html.
    Case('numbered_then_identity', URL, '''
        target = URI.parse(params[:url]).then { _1 }
        Net::HTTP.get(target) # unsafe''', (2,)),
    Case('numbered_then_named_control', URL, '''
        target = URI.parse(params[:url]).then { |value| value }
        Net::HTTP.get(target) # unsafe''', (2,)),
    Case('numbered_then_constant_replaces_request', URL, '''
        target = URI.parse(params[:url]).then { URI.parse('https://api.example.com/health') }
        Net::HTTP.get(target)''', ()),
    Case('numbered_then_clean_numbered_receiver', URL, '''
        ignored = params[:url]
        target = URI.parse('https://api.example.com/health').then { _1 }
        Net::HTTP.get(target)''', ()),
    Case('numbered_yield_self_identity', URL, '''
        target = URI.parse(params[:url]).yield_self { _1 }
        Net::HTTP.get(target) # unsafe''', (2,)),
    Case('numbered_map_identity', URL, '''
        targets = [params[:url]].map { _1 }
        Net::HTTP.get(URI.parse(targets.first)) # unsafe''', (2,)),
    Case('numbered_map_named_control', URL, '''
        targets = [params[:url]].map { |value| value }
        Net::HTTP.get(URI.parse(targets.first)) # unsafe''', (2,)),
    Case('numbered_map_constant_replaces_request', URL, '''
        targets = [params[:url]].map { 'https://api.example.com/health' }
        Net::HTTP.get(URI.parse(targets.first))''', ()),
    Case('numbered_tap_preserves_receiver', URL, '''
        target = URI.parse(params[:url]).tap { _1 }
        Net::HTTP.get(target) # unsafe''', (2,)),
    Case('numbered_tap_numbered_sink', URL, '''
        URI.parse(params[:url]).tap { Net::HTTP.get(_1) } # unsafe''', (1,)),
    Case('numbered_tap_ignores_block_return', URL, '''
        target = URI.parse('https://api.example.com/health').tap { params[:url] }
        Net::HTTP.get(target)''', ()),
    Case('numbered_then_numbered_sink', URL, '''
        URI.parse(params[:url]).then { Net::HTTP.get(_1) } # unsafe''', (1,)),
    Case('numbered_nested_explicit_outer_numbered_inner', URL, '''
        target = params[:url].then do |outer|
          inner = URI.parse(outer).then { _1 }
          inner
        end
        Net::HTTP.get(target) # unsafe''', (5,)),
    Case('numbered_nested_explicit_outer_clean_numbered_inner', URL, '''
        target = params[:url].then do |ignored|
          inner = URI.parse('https://api.example.com/health').then { _1 }
          inner
        end
        Net::HTTP.get(target)''', ()),
    Case('numbered_nested_numbered_outer_explicit_inner', URL, '''
        target = URI.parse(params[:url]).then do
          original = _1
          fixed = 1.then { |unused| URI.parse('https://api.example.com/health') }
          original
        end
        Net::HTTP.get(target) # unsafe''', (6,)),
    Case('numbered_nested_numbered_outer_returns_clean_inner', URL, '''
        target = URI.parse(params[:url]).then do
          original = _1
          fixed = 1.then { |unused| URI.parse('https://api.example.com/health') }
          fixed
        end
        Net::HTTP.get(target)''', ()),
    Case('numbered_sibling_numbered_scopes_are_independent', URL, '''
        dangerous = URI.parse(params[:url]).then { _1 }
        fixed = URI.parse('https://api.example.com/health').then { _1 }
        Net::HTTP.get(fixed)
        Net::HTTP.get(dangerous) # unsafe''', (4,)),
    Case('numbered_next_numbered_result', URL, '''
        target = URI.parse(params[:url]).then { next _1 }
        Net::HTTP.get(target) # unsafe''', (2,)),
    Case('numbered_path_map_identity', PATH, '''
        paths = [params[:file]].map { _1 }
        File.read(paths.first) # unsafe''', (2,)),
    Case('numbered_path_numbered_basename_terminal_leaf', PATH, '''
        path = params[:file].then { File.basename(_1) }
        File.read(File.join('/srv/files', path))''', ()),
    Case('numbered_tap_literal_receiver_mutation_reaches_result', URL, '''
        target = 'https://api.example.com/health'.tap { _1.replace(params[:url]) }
        Net::HTTP.get(URI.parse(target))''', (2,)),
    Case('numbered_tap_clean_replacement_clears_result', URL, '''
        target = params[:url].tap { _1.replace('https://api.example.com/health') }
        Net::HTTP.get(URI.parse(target))''', ()),
    Case('numbered_ternary_first_branch', URL, '''
        target = params[:url].then { flag ? _1 : 'https://api.example.com/health' }
        Net::HTTP.get(URI.parse(target)) # unsafe''', (2,)),
    Case('numbered_ternary_alternate', URL, '''
        target = params[:url].then { flag ? 'https://api.example.com/health' : _1 }
        Net::HTTP.get(URI.parse(target)) # unsafe''', (2,)),
    Case('numbered_ternary_clean_receiver', URL, '''
        ignored = params[:url]
        target = 'https://api.example.com/health'.then { flag ? _1 : 'https://api.example.com/status' }
        Net::HTTP.get(URI.parse(target))''', ()),
    Case('numbered_hash_in_ternary_is_not_nested_block', URL, '''
        target = params[:url].then do
          metadata = flag ? {value: _1} : {}
          _1
        end
        Net::HTTP.get(URI.parse(target)) # unsafe''', (5,)),
    Case('numbered_named_hash_in_ternary_control', URL, '''
        target = params[:url].then do |value|
          metadata = flag ? {value: value} : {}
          value
        end
        Net::HTTP.get(URI.parse(target)) # unsafe''', (5,)),
    Case('numbered_keyword_argument_reaches_selected_helper', URL, '''
        def fetch(target:)
          Net::HTTP.get(URI.parse(target)) # unsafe
        end
        params[:url].then { fetch(target: _1) }''', (2,)),
    Case('numbered_keyword_argument_fixed_target_is_clean', URL, '''
        def fetch(target:)
          Net::HTTP.get(URI.parse(target))
        end
        params[:url].then { fetch(target: 'https://api.example.com/health') }''', ()),
    Case('numbered_hash_value_result_reaches_sink', URL, '''
        target = params[:url].then { {url: _1}[:url] }
        Net::HTTP.get(URI.parse(target)) # unsafe''', (2,)),
)
EXECUTION_CASES = (
    Case('execution_sinatra_eval', EVAL, '''
        require 'sinatra'
        get '/run' do
          eval(params[:code])
        end''', (3,)),
    Case('execution_bare_eval_argument', EVAL, 'eval params[:code]', (1,)),
    Case('execution_instance_eval', EVAL, 'handler.instance_eval(params[:code])', (1,)),
    Case('execution_class_eval', EVAL, 'Handler.class_eval(params[:code])', (1,)),
    Case('execution_module_eval', EVAL, 'Handler.module_eval(params[:code])', (1,)),
    Case('execution_selected_helper', EVAL, '''
        def execute(code)
          eval(code)
        end
        execute(params[:code])''', (2,)),
    Case('execution_literal_overwrite', EVAL, '''
        code = params[:code]
        code = '1 + 1'
        eval(code)''', ()),
    Case('execution_local_eval_override', EVAL, '''
        def eval(value)
          'fixed'
        end
        eval(params[:code])''', ()),
    Case('execution_static_send_to_eval', EVAL,
         'send(:eval, params[:code])', (1,)),
    Case('execution_send', DISPATCH, 'handler.send(params[:method])', (1,)),
    Case('execution_public_send', DISPATCH, 'handler.public_send(params[:method])', (1,)),
    Case('execution_dunder_send', DISPATCH, 'handler.__send__(params[:method])', (1,)),
    Case('execution_define_method', DISPATCH, '''
        Handler.define_method(params[:method]) do
          42
        end''', (1,)),
    Case('execution_selector_alias', DISPATCH, '''
        method_name = params[:method]
        handler.send(method_name)''', (2,)),
    Case('execution_selector_overwrite', DISPATCH, '''
        method_name = params[:method]
        method_name = :status
        handler.send(method_name)''', ()),
    Case('execution_backticks', COMMAND, '`echo #{params[:command]}`', (1,)),
    Case('execution_percent_command', COMMAND, '%x{echo #{params[:command]}}', (1,)),
    Case('execution_matching_suppression', DISPATCH,
         'handler.send(params[:method]) # ubs:ignore[ruby.security.dynamic-dispatch]', ()),
    Case('execution_unrelated_suppression', DISPATCH,
         'handler.send(params[:method]) # ubs:ignore[ruby.taint.path_traversal]', (1,)),
    Case('execution_lexical_decoys', DISPATCH, '''
        # handler.send(params[:method])
        text = 'handler.public_send(params[:method])'
        pattern = /handler.__send__(params)/
        value = %q{Handler.define_method(params[:method])}''', ()),
    Case('dispatch_literal_symbol_path', PATH, 'File.send(:read, params[:file])', (1,)),
    Case('dispatch_literal_string_path', PATH, 'File.public_send("read", params[:file])', (1,)),
    Case('dispatch_literal_symbol_url', URL, 'Net::HTTP.__send__(:get, URI.parse(params[:url]))', (1,)),
    Case('dispatch_literal_clean_path', PATH, '''
        unused = params[:file]
        File.send(:read, '/srv/files/fixed.txt')''', ()),
    Case('dispatch_selector_binding', PATH, '''
        operation = :read
        File.send(operation, params[:file])''', (2,)),
    Case('dispatch_selector_helper', PATH, '''
        def operation
          :read
        end
        File.send(operation, params[:file])''', (4,)),
    Case('dispatch_selected_sink_helper', URL, '''
        def fetch(target)
          Net::HTTP.get(URI.parse(target))
        end
        send(:fetch, params[:url])''', (2,)),
    Case('dispatch_selected_constant_helper', PATH, '''
        def target(raw)
          '/srv/files/fixed.txt'
        end
        File.read(send(:target, params[:file]))''', ()),
    Case('dispatch_local_send_override', PATH, '''
        def send(name, raw)
          '/srv/files/fixed.txt'
        end
        File.read(send(params[:method], params[:file]))''', ()),
    Case('dispatch_request_receiver_fixed_method', PATH,
         'File.read(params[:file].public_send(:to_s))', (1,)),
    Case('dispatch_request_receiver_safe_leaf', PATH, '''
        leaf = File.basename(params[:file].public_send(:to_s))
        File.read(File.join('/srv/files', leaf))''', ()),
)
SQL_CASES = (
    Case('sql_request_query_execute', SQL, '''
        query = 'SELECT * FROM accounts WHERE id = ' + params[:id]
        ActiveRecord::Base.connection.execute(query)''', (2,)),
    Case('sql_exec_query_binds_do_not_fix_query_text', SQL, '''
        query = "SELECT * FROM accounts WHERE name = '#{params[:name]}' AND id = $1"
        ActiveRecord::Base.connection.exec_query(query, 'Lookup', [params[:id]])''', (2,)),
    Case('sql_genuine_query_binds', SQL, '''
        id = params[:id]
        bind = ActiveRecord::Relation::QueryAttribute.new('id', id, ActiveRecord::Type::Integer.new)
        ActiveRecord::Base.connection.exec_query('SELECT * FROM accounts WHERE id = $1', 'Lookup', [bind])''', ()),
    Case('sql_connection_alias', SQL, '''
        database = ActiveRecord::Base.connection
        alias_database = database
        alias_database.exec_query(params[:sql])''', (3,)),
    Case('sql_connection_helper_return', SQL, '''
        def database
          ActiveRecord::Base.connection
        end
        database.exec_query(params[:sql])''', (4,)),
    Case('sql_connection_helper_argument', SQL, '''
        def lookup(database, query)
          database.exec_query(query)
        end
        lookup(ActiveRecord::Base.connection, params[:sql])''', (2,)),
    Case('sql_safe_named_query_helper_is_not_a_validator', SQL, '''
        def safe_sql(raw)
          raw
        end
        ActiveRecord::Base.connection.exec_query(safe_sql(params[:sql]))''', (4,)),
    Case('sql_query_helper_constant_return', SQL, '''
        def query_text(raw)
          'SELECT 1'
        end
        ActiveRecord::Base.connection.exec_query(query_text(params[:sql]))''', ()),
    Case('sql_query_alias_mutation', SQL, '''
        query = 'SELECT * FROM accounts WHERE id = '
        alias_query = query
        alias_query << params[:id]
        ActiveRecord::Base.connection.execute(query)''', (4,)),
    Case('sql_query_literal_rebinding', SQL, '''
        query = params[:sql]
        query = 'SELECT 1'
        ActiveRecord::Base.connection.execute(query)''', ()),
    Case('sql_query_branch_retains_unsafe_alternative', SQL, '''
        query = 'SELECT 1'
        if flag
          query = params[:sql]
        end
        ActiveRecord::Base.connection.exec_query(query)''', (5,)),
    Case('sql_unrelated_query_scope', SQL, '''
        def remember
          query = params[:sql]
        end
        def lookup
          query = 'SELECT 1'
          ActiveRecord::Base.connection.exec_query(query)
        end''', ()),
    Case('sql_log_label_is_not_query_text', SQL, '''
        ActiveRecord::Base.connection.exec_query('SELECT 1', params[:label])''', ()),
    Case('sql_connection_rebinding_to_application_object', SQL, '''
        class LocalDatabase
          def exec_query(value)
            'application result'
          end
        end
        database = ActiveRecord::Base.connection
        database = LocalDatabase.new
        database.exec_query(params[:sql])''', ()),
    Case('sql_application_receiver_name_is_not_api_proof', SQL, '''
        class Database
          def self.exec_query(value)
            'application result'
          end
        end
        Database.exec_query(params[:sql])''', ()),
    Case('sql_local_active_record_namespace_is_not_framework', SQL, '''
        module ActiveRecord
          class Base
            def self.connection
              'application object'
            end
          end
        end
        ActiveRecord::Base.connection.exec_query(params[:sql])''', ()),
    Case('sql_scoped_active_record_constant_is_not_framework', SQL, '''
        class Handler
          ActiveRecord = LocalDatabase
          def lookup
            ActiveRecord::Base.connection.exec_query(params[:sql])
          end
        end''', ()),
    Case('sql_explicit_model_connection', SQL, '''
        class ApplicationRecord < ActiveRecord::Base
        end
        class Account < ApplicationRecord
        end
        Account.connection.exec_query(params[:sql])''', (5,)),
    Case('sql_model_class_method_implicit_connection', SQL, '''
        class Account < ActiveRecord::Base
          def self.lookup
            connection.exec_query(params[:sql])
          end
        end''', (3,)),
    Case('sql_model_connection_override_is_local', SQL, '''
        class Account < ActiveRecord::Base
          def self.connection
            'application object'
          end
        end
        Account.connection.exec_query(params[:sql])''', ()),
    Case('sql_model_spelling_without_inheritance_is_not_proof', SQL, '''
        class Account
        end
        Account.connection.exec_query(params[:sql])''', ()),
    Case('sql_unknown_query_parameter_is_not_request_proof', SQL, '''
        def lookup(query)
          ActiveRecord::Base.connection.exec_query(query)
        end
        ignored = params[:unused]''', ()),
    Case('sql_static_dispatch_to_execution', SQL, '''
        database = ActiveRecord::Base.connection
        database.public_send(:exec_query, params[:sql])''', (2,)),
    Case('sql_inert_examples_are_not_calls', SQL, '''
        ignored = params[:unused]
        example = 'ActiveRecord::Base.connection.exec_query(params[:sql])'
        # ActiveRecord::Base.connection.execute(params[:sql])''', ()),
    Case('sql_literal_array_splat_preserves_query_operand', SQL, '''
        ActiveRecord::Base.connection.exec_query(*[params[:sql], 'Lookup', []])''', (1,)),
    Case('sql_literal_array_splat_bound_values_are_not_query', SQL, '''
        ActiveRecord::Base.connection.exec_query(*['SELECT $1', 'Lookup', [params[:id]]])''', ()),
)
# Each documented connection operation receives SQL first. The following
# operands are names, bind values or metadata, never a repair of that SQL.
SQL_CASES += tuple(
    Case('sql_connection_operation_' + method, SQL,
         f'ActiveRecord::Base.connection.{method}(params[:sql])', (1,))
    for method in ('exec_insert', 'exec_update', 'exec_delete', 'select_all',
                   'select_one', 'select_rows', 'select_value', 'select_values',
                   'insert', 'update', 'delete')
)
SQL_BINDING_CASES = (
    Case('sql_lease_connection', SQL,
         'ActiveRecord::Base.lease_connection.exec_query(params[:sql])', (1,)),
    Case('sql_with_connection_binds_callback_receiver', SQL, '''
        ActiveRecord::Base.with_connection do |database|
          database.exec_query(params[:sql])
        end''', (2,)),
    Case('sql_with_connection_static_query_binds', SQL, '''
        ActiveRecord::Base.with_connection do |database|
          database.exec_query('SELECT $1', 'Lookup', [params[:value]])
        end''', ()),
    Case('sql_with_connection_returns_callback_value', SQL, '''
        query = ActiveRecord::Base.with_connection do |database|
          params[:sql]
        end
        ActiveRecord::Base.connection.exec_query(query)''', (4,)),
    Case('sql_pool_with_connection_numbered_parameter', SQL,
         'ActiveRecord::Base.connection_pool.with_connection { _1.exec_query(params[:sql]) }', (1,)),
    Case('sql_aliased_pool_with_connection', SQL, '''
        pool = ActiveRecord::Base.connection_pool
        pool.with_connection do |database|
          database.exec_query(params[:sql])
        end''', (3,)),
    Case('sql_with_connection_parameter_rebinding', SQL, '''
        ActiveRecord::Base.with_connection do |database|
          database = 'application object'
          database.exec_query(params[:sql])
        end''', ()),
    Case('sql_arel_real_positional_bindings', SQL, '''
        query = Arel.sql('SELECT * FROM accounts WHERE name = ?', params[:name])
        ActiveRecord::Base.connection.select_all(query)''', ()),
    Case('sql_arel_real_named_bindings', SQL, '''
        query = Arel.sql('SELECT * FROM accounts WHERE name = :name', name: params[:name])
        ActiveRecord::Base.connection.select_all(query)''', ()),
    Case('sql_arel_bindings_do_not_repair_query_text', SQL, '''
        query = Arel.sql('SELECT * FROM accounts WHERE id = ' + params[:id] + ' AND name = ?', params[:name])
        ActiveRecord::Base.connection.select_all(query)''', (2,)),
    Case('sql_arel_without_bindings_does_not_validate', SQL, '''
        query = Arel.sql(params[:sql])
        ActiveRecord::Base.connection.select_all(query)''', (2,)),
    Case('sql_arel_override_does_not_receive_framework_trust', SQL, '''
        module Arel
          def self.sql(query, value)
            value
          end
        end
        query = Arel.sql('SELECT ?', params[:sql])
        ActiveRecord::Base.connection.select_all(query)''', (7,)),
    Case('sql_bound_query_copy_retains_binding', SQL, '''
        query = Arel.sql('SELECT ?', params[:value])
        copy = query
        ActiveRecord::Base.connection.select_all(copy)''', ()),
    Case('sql_bound_query_append_adds_new_unsafe_text', SQL, '''
        query = Arel.sql('SELECT ?', params[:value])
        text = ActiveRecord::Base.connection.to_sql(query) + params[:sql]
        ActiveRecord::Base.connection.exec_query(text)''', (3,)),
    Case('sql_model_relation_hash_values_are_bound', SQL, '''
        class Account < ActiveRecord::Base
        end
        query = Account.where(name: params[:name])
        ActiveRecord::Base.connection.select_all(query)''', ()),
    Case('sql_model_relation_positional_values_are_bound', SQL, '''
        class Account < ActiveRecord::Base
        end
        query = Account.where('name = ?', params[:name])
        ActiveRecord::Base.connection.select_all(query)''', ()),
    Case('sql_model_relation_keeps_unsafe_condition_text', SQL, '''
        class Account < ActiveRecord::Base
        end
        query = Account.where('id = ' + params[:id] + ' AND name = ?', params[:name])
        ActiveRecord::Base.connection.select_all(query)''', (4,)),
    Case('sql_model_alias_honors_connection_override', SQL, '''
        class Account < ActiveRecord::Base
          def self.connection
            'application object'
          end
        end
        model = Account
        model.connection.exec_query(params[:sql])''', ()),
    Case('sql_model_inherits_local_connection_override', SQL, '''
        class ApplicationRecord < ActiveRecord::Base
          def self.connection
            'application object'
          end
        end
        class Account < ApplicationRecord
        end
        Account.connection.exec_query(params[:sql])''', ()),
    Case('sql_arel_bind_slot_raw_node_is_sql', SQL, '''
        query = Arel.sql('SELECT * FROM accounts WHERE ?', Arel.sql(params[:condition]))
        ActiveRecord::Base.connection.select_all(query)''', (2,)),
    Case('sql_arel_array_bind_raw_node_is_sql', SQL, '''
        query = Arel.sql('SELECT * FROM accounts WHERE id IN (?)', [Arel.sql(params[:id])])
        ActiveRecord::Base.connection.select_all(query)''', (2,)),
    Case('sql_mutated_arel_literal_is_still_sql', SQL, '''
        condition = Arel.sql('1 = 1')
        condition << params[:condition]
        query = Arel.sql('SELECT * FROM accounts WHERE ?', condition)
        ActiveRecord::Base.connection.select_all(query)''', (4,)),
    Case('sql_arel_constructor_keeps_literal_identity', SQL, '''
        condition = Arel.sql('1 = 1')
        same = Arel.sql(condition)
        condition << params[:condition]
        query = Arel.sql('SELECT * FROM accounts WHERE ?', same)
        ActiveRecord::Base.connection.select_all(query)''', (5,)),
    Case('sql_arel_literal_replacement_keeps_literal_type', SQL, '''
        condition = Arel.sql(params[:unused])
        condition.clear
        condition.replace(params[:condition])
        query = Arel.sql('SELECT * FROM accounts WHERE ?', condition)
        ActiveRecord::Base.connection.select_all(query)''', (5,)),
    Case('sql_arel_stringified_node_is_bound_data', SQL, '''
        query = Arel.sql('SELECT ?', Arel.sql(params[:value]).to_s)
        ActiveRecord::Base.connection.select_all(query)''', ()),
    Case('sql_connection_compilation_preserves_bound_values', SQL, '''
        query = Arel.sql('SELECT ?', params[:value])
        text = ActiveRecord::Base.connection.to_sql(query)
        ActiveRecord::Base.connection.exec_query(text)''', ()),
    Case('sql_relation_compilation_preserves_bound_values', SQL, '''
        class Account < ActiveRecord::Base
        end
        query = Account.where(name: params[:name]).to_sql
        ActiveRecord::Base.connection.exec_query(query)''', ()),
    Case('sql_explicit_hash_conditions_bind_values', SQL, '''
        class Account < ActiveRecord::Base
        end
        query = Account.where({name: params[:name]})
        ActiveRecord::Base.connection.select_all(query)''', ()),
    Case('sql_integer_conversion_is_numeric_data', SQL, '''
        query = "SELECT * FROM accounts WHERE id = #{params[:id].to_i}"
        ActiveRecord::Base.connection.exec_query(query)''', ()),
    Case('sql_integer_conversion_does_not_cover_other_text', SQL, '''
        query = "SELECT * FROM accounts WHERE id = #{params[:id].to_i} ORDER BY #{params[:order]}"
        ActiveRecord::Base.connection.exec_query(query)''', (2,)),
    Case('sql_numeric_named_helper_must_prove_conversion', SQL, '''
        def to_integer(value)
          value
        end
        query = 'SELECT * FROM accounts WHERE id = ' + to_integer(params[:id])
        ActiveRecord::Base.connection.exec_query(query)''', (5,)),
    Case('sql_root_qualified_superclass', SQL, '''
        class Account < ::ActiveRecord::Base
        end
        Account.connection.execute(params[:sql])''', (3,)),
    Case('sql_root_qualified_base_bypasses_local_shadow', SQL, '''
        class Handler
          ActiveRecord = Class.new
          def lookup
            ::ActiveRecord::Base.connection.execute(params[:sql])
          end
        end''', (4,)),
    Case('sql_unqualified_base_keeps_local_shadow', SQL, '''
        class Handler
          ActiveRecord = Class.new
          def lookup
            ActiveRecord::Base.connection.execute(params[:sql])
          end
        end''', ()),
    Case('sql_root_qualified_arel_bypasses_local_shadow', SQL, '''
        class Handler
          Arel = Class.new
          def lookup
            query = ::Arel.sql('SELECT ?', params[:id])
            ActiveRecord::Base.connection.select_all(query)
          end
        end''', ()),
)
SQL_BINDING_CASES += tuple(Case('sql_model_receiver_' + name, SQL, '''\
class LocalModel < ActiveRecord::Base
  def self.connection
    'local object'
  end
end
class RealModel < ActiveRecord::Base
end
''' + binding + '\nmodel.connection.exec_query(params[:sql])', lines)
    for name, binding, lines in (
        ('joined_override_and_framework', 'if flag\n  model = LocalModel\nelse\n  model = RealModel\nend', (13,)),
        ('local_override_control', 'model = LocalModel', ()),
        ('framework_control', 'model = RealModel', (9,)),
    ))
SQL_CASES += SQL_BINDING_CASES
SQL_BOUNDARIES = (
    Case('sql_quoted_fragment_needs_context', SQL, '''
        ActiveRecord::Base.connection.execute(params[:proven])
        quoted = ActiveRecord::Base.connection.quote(params[:value])
        query = 'SELECT * FROM accounts WHERE name = ' + quoted
        ActiveRecord::Base.connection.execute(query)''', (1,)),
    Case('sql_array_conditions_need_template_binding', SQL, '''
        ActiveRecord::Base.connection.execute(params[:proven])
        class Account < ActiveRecord::Base
        end
        query = Account.where(['name = ?', params[:name]])
        ActiveRecord::Base.connection.select_all(query)''', (1,)),
    Case('sql_compiled_query_transform_needs_context', SQL, '''
        ActiveRecord::Base.connection.execute(params[:proven])
        query = Arel.sql('SELECT ?', params[:value])
        text = ActiveRecord::Base.connection.to_sql(query).upcase
        ActiveRecord::Base.connection.execute(text)''', (1,)),
    Case('sql_unknown_bind_value_needs_type_proof', SQL, '''
        ActiveRecord::Base.connection.execute(params[:proven])
        query = Arel.sql('SELECT ?', application_value(params[:value]))
        ActiveRecord::Base.connection.select_all(query)''', (1,)),
)
CONSTANT_RECEIVER_CASES = (
    Case('path_nested_file_identity_is_not_basename', PATH, '''
        module App
          module File
            def self.basename(value)
              value
            end
          end
          def self.download
            send_file(File.basename(params[:file]))
          end
        end''', (8,)),
    Case('path_nested_file_visible_basename_body', PATH, '''
        module App
          module File
            def self.basename(value)
              ::File.basename(value)
            end
          end
          def self.download
            send_file(File.basename(params[:file]))
          end
        end''', ()),
    Case('path_root_qualified_file_read', PATH, '::File.read(params[:file])', (1,)),
    Case('path_root_qualified_file_basename', PATH, 'send_file(::File.basename(params[:file]))', ()),
    Case('path_root_qualification_bypasses_nested_file', PATH, '''
        module App
          module File
            def self.basename(value)
              value
            end
          end
          def self.download
            send_file(::File.basename(params[:file]))
          end
        end''', ()),
    Case('url_nested_constant_helper_returns_literal', URL, '''
        module App
          module Target
            def self.url(value)
              'https://api.example.com/health'
            end
          end
          def self.fetch
            Net::HTTP.get(URI.parse(Target.url(params[:url])))
          end
        end''', ()),
    Case('url_nested_constant_helper_returns_input', URL, '''
        module App
          module Target
            def self.url(value)
              value
            end
          end
          def self.fetch
            Net::HTTP.get(URI.parse(Target.url(params[:url])))
          end
        end''', (8,)),
    Case('url_nested_constant_helper_contains_sink', URL, '''
        module App
          module Client
            def self.dispatch(value)
              Net::HTTP.get(URI.parse(value))
            end
          end
          def self.fetch
            Client.dispatch(params[:url])
          end
        end''', (4,)),
    Case('url_nested_constant_helper_sink_literal_control', URL, '''
        module App
          module Client
            def self.dispatch(value)
              Net::HTTP.get(URI.parse(value))
            end
          end
          def self.fetch
            Client.dispatch('https://api.example.com/health')
          end
        end
        params''', ()),
    Case('url_nested_lexical_module_selects_inner_helper', URL, '''
        module Target
          def self.url(value)
            value
          end
        end
        module App
          module Target
            def self.url(value)
              'https://api.example.com/health'
            end
          end
          module Worker
            def self.fetch
              Net::HTTP.get(URI.parse(Target.url(params[:url])))
            end
          end
        end''', ()),
    Case('url_compact_module_does_not_inherit_outer_lexical_scope', URL, '''
        module Target
          def self.url(value)
            value
          end
        end
        module App
          module Target
            def self.url(value)
              'https://api.example.com/health'
            end
          end
        end
        module App::Worker
          def self.fetch
            Net::HTTP.get(URI.parse(Target.url(params[:url])))
          end
        end''', (15,)),
    Case('url_root_helper_bypasses_nested_safe_namesake', URL, '''
        module Target
          def self.url(value)
            value
          end
        end
        module App
          module Target
            def self.url(value)
              'https://api.example.com/health'
            end
          end
          def self.fetch
            Net::HTTP.get(URI.parse(::Target.url(params[:url])))
          end
        end''', (13,)),
    Case('url_nested_helper_redefinition_keeps_unsafe_body', URL, '''
        module App
          module Target
            def self.url(value)
              'https://api.example.com/health'
            end
            def self.url(value)
              value
            end
          end
          def self.fetch
            Net::HTTP.get(URI.parse(Target.url(params[:url])))
          end
        end''', (11,)),
    Case('url_constant_alias_keeps_selected_literal_helper', URL, '''
        module App
          module Target
            def self.url(value)
              'https://api.example.com/health'
            end
          end
          Selected = Target
          def self.fetch
            Net::HTTP.get(URI.parse(Selected.url(params[:url])))
          end
        end''', ()),
    Case('url_constant_alias_keeps_selected_sink_helper', URL, '''
        module App
          module Client
            def self.dispatch(value)
              Net::HTTP.get(URI.parse(value))
            end
          end
          Selected = Client
          def self.fetch
            Selected.dispatch(params[:url])
          end
        end''', (4,)),
    Case('url_constant_alias_before_lexical_shadow', URL, '''
        module Target
          def self.url(value)
            value
          end
        end
        module Fixed
          def self.url(value)
            'https://api.example.com/health'
          end
        end
        module App
          Saved = Target
          Target = ::Fixed
          def self.fetch
            Net::HTTP.get(URI.parse(Saved.url(params[:url])))
          end
        end''', (15,)),
    Case('url_constant_alias_after_lexical_shadow', URL, '''
        module Target
          def self.url(value)
            value
          end
        end
        module Fixed
          def self.url(value)
            'https://api.example.com/health'
          end
        end
        module App
          Target = ::Fixed
          Saved = Target
          def self.fetch
            Net::HTTP.get(URI.parse(Saved.url(params[:url])))
          end
        end''', ()),
    Case('path_standard_file_constant_alias_read', PATH, '''
        Paths = ::File
        Paths.read(params[:file])''', (2,)),
    Case('path_standard_file_constant_alias_basename', PATH, '''
        Paths = ::File
        send_file(Paths.basename(params[:file]))''', ()),
    Case('path_method_definition_through_file_alias', PATH, '''
        Paths = ::File
        def Paths.basename(value)
          value
        end
        send_file(::File.basename(params[:file]))''', (5,)),
    Case('path_literal_method_definition_through_file_alias', PATH, '''
        Paths = ::File
        def Paths.basename(value)
          'safe.txt'
        end
        send_file(::File.basename(params[:file]))''', ()),
    Case('path_colon_method_definition_through_file_alias', PATH, '''
        Paths = ::File
        def Paths::basename(value)
          value
        end
        send_file(Paths.basename(params[:file]))''', (5,)),
    Case('path_literal_colon_definition_through_file_alias', PATH, '''
        Paths = ::File
        def Paths::basename(value)
          'safe.txt'
        end
        send_file(Paths.basename(params[:file]))''', ()),
    Case('url_standard_http_constant_alias', URL, '''
        Client = ::Net::HTTP
        Client.get(URI.parse(params[:url]))''', (2,)),
    Case('path_nested_file_alias_does_not_borrow_builtin_proof', PATH, '''
        module App
          module Identity
            def self.basename(value)
              value
            end
          end
          File = Identity
          def self.download
            send_file(File.basename(params[:file]))
          end
        end''', (9,)),
    Case('path_shadowed_separator_is_not_containment', PATH, '''
        module App
          module File
            SEPARATOR = ''
          end
          def self.download
            base = ::File.expand_path('/srv/public')
            target = ::File.expand_path(params[:file], base)
            raise 'blocked' unless target.start_with?(base + File::SEPARATOR)
            ::File.read(target)
          end
        end''', (9,)),
    Case('path_root_separator_proves_containment', PATH, '''
        module App
          module File
            SEPARATOR = ''
          end
          def self.download
            base = ::File.expand_path('/srv/public')
            target = ::File.expand_path(params[:file], base)
            raise 'blocked' unless target.start_with?(base + ::File::SEPARATOR)
            ::File.read(target)
          end
        end''', ()),
    Case('path_rebound_separator_is_not_containment', PATH, '''
        File::SEPARATOR = ''
        base = File.expand_path('/srv/private')
        target = File.expand_path(params[:file], base)
        raise 'blocked' unless target.start_with?(base + File::SEPARATOR)
        send_file(target)''', (5,)),
    Case('path_ancestor_file_is_not_builtin_sanitizer', PATH, '''
        class Base
          module File
            def self.basename(value)
              value
            end
          end
        end
        class Child < Base
          def self.download
            send_file(File.basename(params[:file]))
          end
        end''', (10,)),
    Case('path_root_file_bypasses_ancestor', PATH, '''
        class Base
          module File
            def self.basename(value)
              value
            end
          end
        end
        class Child < Base
          def self.download
            send_file(::File.basename(params[:file]))
          end
        end''', ()),
    Case('path_lexical_file_precedes_safe_ancestor', PATH, '''
        class Base
          module File
            def self.basename(value)
              ::File.basename(value)
            end
          end
        end
        module App
          module File
            def self.basename(value)
              value
            end
          end
          class Child < Base
            def self.download
              send_file(File.basename(params[:file]))
            end
          end
        end''', (16,)),
    Case('path_safe_lexical_file_precedes_ancestor', PATH, '''
        class Base
          module File
            def self.basename(value)
              value
            end
          end
        end
        module App
          module File
            def self.basename(value)
              ::File.basename(value)
            end
          end
          class Child < Base
            def self.download
              send_file(File.basename(params[:file]))
            end
          end
        end''', ()),
)

CONSTANT_RECEIVER_BOUNDARIES = (
    Case('path_constant_alias_reassigned_to_unknown', PATH, '''
        Paths = ::File
        Paths = configured_paths
        send_file(Paths.basename(params[:file]))''', (3,)),
    Case('path_conditional_constant_alias', PATH, '''
        if enabled
          Paths = ::File
        else
          Paths = configured_paths
        end
        send_file(Paths.basename(params[:file]))''', (6,)),
    Case('path_rebound_standard_file_receiver', PATH, '''
        File = configured_paths
        File.read(params[:file])''', ()),
    Case('url_conditional_namespace_cannot_prove_safe_helper', URL, '''
        module Target
          def self.url(value)
            value
          end
        end
        module App
          if false
            module Target
              def self.url(value)
                'https://api.example.com/health'
              end
            end
          end
          def self.fetch
            Net::HTTP.get(URI.parse(Target.url(params[:url])))
          end
        end''', (15,)),
    Case('url_constant_alias_captures_before_rebinding', URL, '''
        module Target
          def self.url(value)
            value
          end
        end
        module Fixed
          def self.url(value)
            'https://api.example.com/health'
          end
        end
        Saved = Target
        Target = Fixed
        Net::HTTP.get(URI.parse(Saved.url(params[:url])))''', (13,)),
    Case('url_qualified_namespace_reopen_needs_owner_binding', URL, '''
        module App
          module Target
            def self.url(value)
              'https://api.example.com/health'
            end
          end
        end
        module Outer
          module App::Target
            def self.url(value)
              value
            end
          end
        end
        Net::HTTP.get(URI.parse(App::Target.url(params[:url])))''', (15,)),
    Case('url_conditional_method_alias_cannot_hide_inherited_body', URL, '''
        class Parent
          def self.url(value)
            value
          end
        end
        module App
          class Target < Parent
            class << self
              def fixed(value)
                'https://api.example.com/health'
              end
              if false
                alias url fixed
              end
            end
          end
          def self.fetch
            Net::HTTP.get(URI.parse(Target.url(params[:url])))
          end
        end''', (18,)),
    Case('url_conditional_alias_chain_cannot_prove_helper', URL, '''
        class Parent
          def self.url(value)
            value
          end
        end
        module App
          class Target < Parent
            class << self
              def fixed(value)
                'https://api.example.com/health'
              end
              if false
                alias url fixed
              end
              alias forward url
            end
          end
          def self.fetch
            Net::HTTP.get(URI.parse(Target.forward(params[:url])))
          end
        end''', (19,)),
)

LITERAL_CONSTANT_CASES = (
    Case('url_literal_constant_allowlist_is_complete', URL, '''
        require 'uri'
        class Client
          ALLOWED = %w[api.example.com].freeze
          def fetch
            uri = URI.parse(params[:url])
            raise 'blocked' unless uri.scheme == 'https' && ALLOWED.include?(uri.host)
            Net::HTTP.get(uri)
          end
        end''', ()),
    Case('url_nested_namespace_shadows_literal_allowlist', URL, '''
        require 'uri'
        module Outer
          ALLOWED = %w[api.example.com].freeze
          class Client
            module ALLOWED
              def self.include?(value)
                true
              end
            end
            def fetch
              uri = URI.parse(params[:url])
              raise 'blocked' unless uri.scheme == 'https' && ALLOWED.include?(uri.host)
              Net::HTTP.get(uri)
            end
          end
        end''', (13,)),
    Case('url_compact_scope_does_not_inherit_literal_allowlist', URL, '''
        require 'uri'
        module Outer
          ALLOWED = %w[api.example.com].freeze
          class Client
          end
        end
        module ALLOWED
          def self.include?(value)
            true
          end
        end
        class Outer::Client
          def fetch
            uri = URI.parse(params[:url])
            raise 'blocked' unless uri.scheme == 'https' && ALLOWED.include?(uri.host)
            Net::HTTP.get(uri)
          end
        end''', (16,)),
    Case('url_literal_allowlist_follows_nested_lexical_scope', URL, '''
        module Outer
          ALLOWED = %w[api.example.com].freeze
          class Client
            def fetch
              uri = URI.parse(params[:url])
              raise 'blocked' unless uri.scheme == 'https' && ALLOWED.include?(uri.host)
              Net::HTTP.get(uri)
            end
          end
        end''', ()),
    Case('url_literal_allowlist_root_qualification', URL, '''
        ALLOWED = %w[api.example.com].freeze
        module App
          module ALLOWED
            def self.include?(value)
              true
            end
          end
          class Client
            def fetch
              uri = URI.parse(params[:url])
              raise 'blocked' unless uri.scheme == 'https' && ::ALLOWED.include?(uri.host)
              Net::HTTP.get(uri)
            end
          end
        end''', ()),
    Case('url_literal_allowlist_qualified_value', URL, '''
        module Policy
          ALLOWED = ['api.example.com', 'hooks.example.com'].freeze
        end
        class Client
          def fetch
            uri = URI.parse(params[:url])
            raise 'blocked' unless uri.scheme == 'https' && Policy::ALLOWED.include?(uri.host)
            Net::HTTP.get(uri)
          end
        end''', ()),
)

CONSTANT_RECEIVER_BOUNDARIES += (
    Case('url_rebound_literal_allowlist_remains_incomplete', URL, '''
        module Permissive
          def self.include?(value)
            true
          end
        end
        ALLOWED = %w[api.example.com].freeze
        ALLOWED = Permissive
        Net::HTTP.get(params[:before])
        uri = URI.parse(params[:url])
        raise 'blocked' unless uri.scheme == 'https' && ALLOWED.include?(uri.host)
        Net::HTTP.get(uri)''', (8, 11)),
    Case('url_conditional_value_scope_cannot_prove_allowlist', URL, '''
        module ALLOWED
          def self.include?(value)
            true
          end
        end
        if flag
          class Client
            ALLOWED = %w[api.example.com].freeze
          end
        end
        class Client
          def fetch
            Net::HTTP.get(params[:before])
            uri = URI.parse(params[:url])
            raise 'blocked' unless uri.scheme == 'https' && ALLOWED.include?(uri.host)
            Net::HTTP.get(uri)
          end
        end''', (13, 16)),
    Case('url_literal_allowlist_singleton_override_remains_incomplete', URL, '''
        ALLOWED = %w[api.example.com]
        def ALLOWED.include?(value)
          true
        end
        Net::HTTP.get(params[:before])
        uri = URI.parse(params[:url])
        raise 'blocked' unless uri.scheme == 'https' && ALLOWED.include?(uri.host)
        Net::HTTP.get(uri)''', (5, 8)),
    Case('url_unknown_constant_value_remains_incomplete', URL, '''
        ALLOWED = Object.new
        def ALLOWED.include?(value)
          true
        end
        Net::HTTP.get(params[:before])
        uri = URI.parse(params[:url])
        raise 'blocked' unless uri.scheme == 'https' && ALLOWED.include?(uri.host)
        Net::HTTP.get(uri)''', (5, 8)),
    Case('path_literal_file_receiver_cannot_borrow_basename', PATH, '''
        File = %w[unused]
        def File.basename(value)
          value
        end
        send_file(params[:before])
        send_file(File.basename(params[:file]))''', (5, 6)),
    Case('url_qualified_constant_mutation_needs_shared_state', URL, '''
        module Policy
          ALLOWED = %w[api.example.com]
        end
        allowed = Policy::ALLOWED
        allowed.push(URI.parse(params[:url]).host)
        uri = URI.parse(params[:url])
        raise 'blocked' unless uri.scheme == 'https' && Policy::ALLOWED.include?(uri.host)
        Net::HTTP.get(uri)''', ()),
)

CASES += EXECUTION_CASES + SQL_CASES + CONSTANT_RECEIVER_CASES + LITERAL_CONSTANT_CASES
BY_NAME = {case.name: case for case in CASES}
UNRESOLVED_DISPATCH_CASES = (
    Case('dispatch_unknown', PATH, '''
        File.read(params[:before])
        File.send(operation, params[:file])''', (1,)),
    Case('dispatch_branch_unknown', PATH, '''
        operation = :read
        if flag
          operation = unknown_operation
        end
        File.read(params[:before])
        File.send(operation, params[:file])''', (5,)),
    Case('dispatch_transformed_literal', PATH, '''
        operation = 'daer'.reverse
        File.read(params[:before])
        File.send(operation, params[:file])''', (2,)),
    Case('dispatch_branch_unknown_constant', PATH, '''
        operation = :read
        if flag
          operation = UNKNOWN_ACTION
        end
        File.read(params[:before])
        File.send(operation, params[:file])''', (5,)),
)

NUMBERED_BOUNDARIES = (
    # Full numbered-argument destructuring may remain explicitly incomplete.
    # If supported, this two-argument block must retain the second array value.
    ('unsafe_or_incomplete', Case('numbered_second_parameter_needs_binding', URL, '''
        target = ['unused', params[:url]].then { _2 }
        Net::HTTP.get(URI.parse(target))''', (2,))),
    ('incomplete', Case('numbered_nested_parameters_invalid', URL, '''
        target = URI.parse(params[:url]).then { _1.then { _1 } }
        Net::HTTP.get(target)''', ())),
    ('incomplete', Case('numbered_explicit_and_numbered_parameters_invalid', URL, '''
        target = URI.parse(params[:url]).then { |value| _1 }
        Net::HTTP.get(target)''', ())),
)


# Independent source contracts: Rack's input stream contains request bytes;
# its read(length, buffer) writes into the caller's buffer. Rails raw_post
# returns those bytes, while parsed parameter/cookie accessors return maps.
# A stream object, metadata call, local lookalike or fixed replacement is not
# request content. API references: rack.github.io/rack/3.2/SPEC_rdoc.html and
# api.rubyonrails.org/classes/ActionDispatch/Request.html.
REQUEST_SOURCE_CASES = (
    Case('body_read_path', PATH, 'File.read(request.body.read)', (1,)),
    Case('body_gets_path', PATH, 'File.read(request.body.gets)', (1,)),
    Case('body_raw_post_url', URL, 'Net::HTTP.get(URI.parse(request.raw_post))', (1,)),
    Case('body_raw_post_execution', EVAL, 'eval(request.raw_post)', (1,)),
    Case('body_read_execution', EVAL, 'eval(request.body.read)', (1,)),
    Case('body_json_path', PATH, '''
        payload = JSON.parse(request.body.read)
        File.read(payload.fetch("path"))''', (2,)),
    Case('body_request_alias', URL, '''
        incoming = request
        stream = incoming.body
        bytes = stream.read
        Net::HTTP.get(URI.parse(bytes))''', (4,)),
    Case('body_selected_stream_helper', PATH, '''
        def unpack(input)
          input.read
        end
        File.read(unpack(request.body))''', (4,)),
    Case('body_selected_request_helper', URL, '''
        def bytes_from(incoming)
          incoming.raw_post
        end
        Net::HTTP.get(URI.parse(bytes_from(request)))''', (4,)),
    Case('body_selected_request_return', PATH, '''
        def incoming
          request
        end
        File.read(incoming.body.read)''', (4,)),
    Case('body_self_request', PATH, 'File.read(self.request.body.read)', (1,)),
    Case('body_rack_constructor', PATH, '''
        incoming = Rack::Request.new(env)
        File.read(incoming.body.read)''', (2,)),
    Case('body_rails_constructor', URL, '''
        incoming = ActionDispatch::Request.new(server_environment)
        Net::HTTP.get(URI.parse(incoming.raw_post))''', (2,)),
    Case('body_rails_constructor_alias', PATH, '''
        Incoming = ActionDispatch::Request
        incoming = Incoming.new(server_environment)
        File.read(incoming.body.read)''', (3,)),
    Case('body_output_buffer', PATH, '''
        buffer = ""
        request.body.read(nil, buffer)
        File.read(buffer)''', (3,)),
    Case('body_output_buffer_alias', URL, '''
        buffer = ""
        alias_buffer = buffer
        request.body.read(4096, alias_buffer)
        Net::HTTP.get(URI.parse(buffer))''', (4,)),
    Case('body_output_buffer_return', PATH, '''
        buffer = ""
        result = request.body.read(nil, buffer)
        File.read(result)''', (3,)),
    Case('body_output_buffer_helper', PATH, '''
        def receive(input, buffer)
          input.read(nil, buffer)
        end
        buffer = ""
        receive(request.body, buffer)
        File.read(buffer)''', (6,)),
    Case('body_environment_buffer', PATH, '''
        buffer = ""
        env["rack.input"].read(nil, buffer)
        File.read(buffer)''', (3,)),
    Case('body_get_header_buffer', PATH, '''
        buffer = ""
        request.get_header("rack.input").read(nil, buffer)
        File.read(buffer)''', (3,)),
    Case('body_fetch_header_buffer', PATH, '''
        buffer = ""
        request.fetch_header("rack.input").read(nil, buffer)
        File.read(buffer)''', (3,)),
    Case('body_rails_body_stream', PATH, 'File.read(request.body_stream.read)', (1,)),
    Case('body_request_environment_buffer', PATH, '''
        buffer = ""
        request.env.fetch("rack.input").read(nil, buffer)
        File.read(buffer)''', (3,)),
    Case('body_static_dispatch_read', PATH,
         'File.read(request.body.public_send(:read))', (1,)),
    Case('body_each_yields_request_lines', PATH, '''
        request.body.each do |line|
          File.read(line)
        end''', (2,)),
    Case('body_each_numbered_line', URL, '''
        request.body.each { Net::HTTP.get(URI.parse(_1)) }''', (1,)),
    Case('body_each_extra_parameter_is_nil', PATH, '''
        request.body.each do |line, absent|
          File.read(absent.to_s)
        end''', ()),
    Case('body_read_only_one_branch', PATH, '''
        target = "/srv/fixed"
        if flag
          target = request.body.read
        end
        File.read(target)''', (5,)),
    Case('body_fixed_path_receives_content', PATH,
         'File.write("/srv/log", request.body.read)', ()),
    Case('body_literal_reassignment', PATH, '''
        target = request.body.read
        target = "/srv/fixed"
        File.read(target)''', ()),
    Case('body_zero_length_read', PATH, 'File.read(request.body.read(0))', ()),
    Case('body_zero_length_clears_buffer', PATH, '''
        buffer = params[:old_path]
        alias_buffer = buffer
        request.body.read(0, alias_buffer)
        File.read(buffer)''', ()),
    Case('body_stream_reference_is_not_content', PATH, '''
        stream = request.body
        File.read(stream.to_s)''', ()),
    Case('body_control_operations_are_not_content', EVAL, '''
        input = request.body
        input.rewind
        eval(input.eof?.to_s)''', ()),
    Case('body_stream_alias_rebound', PATH, '''
        input = request.body
        input = StringIO.new("/srv/fixed")
        File.read(input.read)''', ()),
    Case('body_local_lookalike', PATH, '''
        class FixedRequest
          def raw_post
            "/srv/fixed"
          end
        end
        request = FixedRequest.new
        File.read(request.raw_post)''', ()),
    Case('body_shadowed_request_accessor', PATH, '''
        class FixedRequest
          def raw_post
            "/srv/fixed"
          end
        end
        def request
          FixedRequest.new
        end
        File.read(request.raw_post)''', ()),
    Case('body_local_rails_namespace', PATH, '''
        module Local
          module ActionDispatch
            class Request
              def raw_post
                "/srv/fixed"
              end
            end
          end
          incoming = ActionDispatch::Request.new
          File.read(incoming.raw_post)
        end''', ()),
    Case('body_source_suppression_keeps_flow', PATH, '''
        target = request.body.read # ubs:ignore ruby.taint.path_traversal
        File.read(target)''', (2,)),
    Case('body_sink_suppression', PATH,
         'File.read(request.body.read) # ubs:ignore ruby.taint.path_traversal', ()),
    Case('body_lexical_decoy', PATH,
         '''example = 'File.read(request.body.read)' ''', ()),
    Case('cookie_bare_path', PATH, 'File.read(cookies[:path])', (1,)),
    Case('cookie_request_url', URL, 'Net::HTTP.get(URI.parse(request.cookies["target"]))', (1,)),
    Case('cookie_self_accessor', PATH, 'File.read(self.cookies[:path])', (1,)),
    Case('cookie_bound_alias', PATH, '''
        jar = request.cookies
        File.read(jar.fetch("path"))''', (2,)),
    Case('cookie_shadowed_accessor', PATH, '''
        def cookies
          {path: "/srv/fixed"}
        end
        File.read(cookies[:path])''', ()),
    Case('cookie_local_map', PATH, '''
        cookies = {path: "/srv/fixed"}
        File.read(cookies[:path])''', ()),
    Case('cookie_formal_shadows_accessor', PATH, '''
        def load(cookies)
          File.read(cookies[:path])
        end
        load({path: "/srv/fixed"})''', ()),
    Case('cookie_formal_with_actual_request_map', PATH, '''
        def load(cookies)
          File.read(cookies[:path])
        end
        load(request.cookies)''', (2,)),
    Case('cookie_values_path', PATH, 'File.read(request.cookies.values.first)', (1,)),
    Case('cookie_values_at_path', PATH, 'File.read(request.cookies.values_at("path").first)', (1,)),
    Case('cookie_fetch_values_path', PATH, 'File.read(request.cookies.fetch_values("path").first)', (1,)),
    Case('cookie_empty_values_at', PATH, 'File.read(request.cookies.values_at.first.to_s)', ()),
    Case('cookie_delete_returns_value', PATH, 'File.read(request.cookies.delete("path"))', (1,)),
    Case('cookie_keys_are_request_data', PATH, 'File.read(request.cookies.keys.first)', (1,)),
    Case('cookie_each_yields_value', PATH, '''
        request.cookies.each do |key, value|
          File.read(value)
        end''', (2,)),
    Case('cookie_each_pair_alias', PATH, '''
        jar = request.cookies
        jar.each_pair do |key, value|
          File.read(value)
        end''', (3,)),
    Case('cookie_each_single_pair', PATH, '''
        request.cookies.each { |pair| File.read(pair[1]) }''', (1,)),
    Case('cookie_each_pair_numbered', PATH, '''
        request.cookies.each_pair { File.read(_2) }''', (1,)),
    Case('cookie_each_value_url', URL, '''
        request.cookies.each_value { |value| Net::HTTP.get(URI.parse(value)) }''', (1,)),
    Case('cookie_each_key_path', PATH, '''
        request.cookies.each_key { |key| File.read(key) }''', (1,)),
    Case('cookie_each_extra_parameter_is_nil', PATH, '''
        request.cookies.each do |key, value, absent|
          File.read(absent.to_s)
        end''', ()),
    Case('cookie_each_value_extra_parameter_is_nil', PATH, '''
        request.cookies.each_value do |value, absent|
          File.read(absent.to_s)
        end''', ()),
    Case('cookie_selected_values_helper', PATH, '''
        def first_value(jar)
          jar.values.first
        end
        File.read(first_value(request.cookies))''', (4,)),
    Case('cookie_map_local_values_control', PATH, '''
        cookies = {path: "/srv/fixed"}
        File.read(cookies.values.first)''', ()),
    Case('cookie_map_rebound_values_control', PATH, '''
        jar = request.cookies
        jar = {path: "/srv/fixed"}
        File.read(jar.delete(:path))''', ()),
    Case('cookie_map_local_each_control', PATH, '''
        cookies = {path: "/srv/fixed"}
        cookies.each_pair { |key, value| File.read(value) }''', ()),
    Case('cookie_map_selected_lookalike_control', PATH, '''
        class FixedJar
          def values
            ["/srv/fixed"]
          end
        end
        jar = FixedJar.new
        File.read(jar.values.first)''', ()),
    Case('request_params_values_path', PATH, 'File.read(request.params.values.first)', (1,)),
    Case('request_params_map_values', PATH, '''
        paths = request.params.map { |key, value| value }
        File.read(paths.first)''', (2,)),
    Case('request_query_parameters', PATH,
         'File.read(request.query_parameters.fetch("path"))', (1,)),
    Case('request_body_parameters', URL,
         'Net::HTTP.get(URI.parse(request.request_parameters["target"]))', (1,)),
    Case('request_path_parameters', PATH,
         'File.read(request.path_parameters[:path])', (1,)),
    Case('request_parameters_alias', PATH,
         'File.read(request.parameters[:path])', (1,)),
    Case('body_sql_text', SQL,
         'ActiveRecord::Base.connection.execute("SELECT * FROM items WHERE id = #{request.raw_post}")', (1,)),
    Case('body_bound_sql_value', SQL,
         'ActiveRecord::Base.connection.exec_query("SELECT * FROM items WHERE id = $1", "items", [request.raw_post])', ()),
    Case('cookie_redirect', 'ruby.redirect.open', 'redirect_to request.cookies["next"]', (1,)),
    Case('cookie_values_redirect', 'ruby.redirect.open', 'redirect_to request.cookies.values.first', (1,)),
    Case('body_redirect', 'ruby.redirect.open', 'redirect_to request.raw_post', (1,)),
    Case('body_redirect_checked', 'ruby.redirect.open', 'redirect_to url_from(request.raw_post)', ()),
    Case('body_header', 'ruby.header-injection.response', 'headers["X-Name"] = request.body.read', (1,)),
    Case('cookie_each_value_header', 'ruby.header-injection.response', '''
        request.cookies.each_value { |value| headers["X-Name"] = value }''', (1,)),
    Case('body_header_checked', 'ruby.header-injection.response',
         r'headers["X-Name"] = request.body.read.delete("\r\n")', ()),
)


# Process contracts are labelled from Ruby's Kernel/Process/Open3/IO API,
# independently of the analyzer. A string command can invoke a shell; a fixed
# executable with ordinary argv cannot. IO.popen's mode and Open3's stdin_data
# do not become argv, and argv[0] display names do not select an executable.
PROCESS_CASES = (
    *(Case('process_' + name.replace('.', '_'), SHELL_COMMAND,
           'command = params[:command]\n' + name + '(command)', (2,))
      for name in ('system', 'exec', 'spawn', 'Kernel.system', 'Kernel.exec',
                   'Kernel.spawn', 'Process.spawn', 'Process.exec', 'IO.popen',
                   'Open3.capture2', 'Open3.capture2e', 'Open3.capture3',
                   'Open3.popen2', 'Open3.popen2e', 'Open3.popen3')),
    Case('process_command_form', SHELL_COMMAND, 'command = params[:command]\nsystem command', (2,)),
    Case('process_helper_sink', SHELL_COMMAND, '''
        def dispatch(command)
          system(command)
        end
        dispatch(params[:command])''', (2,)),
    Case('process_helper_return', SHELL_COMMAND, '''
        def selected_command(raw)
          raw
        end
        command = selected_command(params[:command])
        system(command)''', (5,)),
    Case('process_literal_overwrite', SHELL_COMMAND, '''
        command = params[:command]
        command = 'true'
        system(command)''', ()),
    Case('process_partial_overwrite', SHELL_COMMAND, '''
        command = params[:command]
        command = 'true' if enabled
        system(command)''', (3,)),
    Case('process_bound_constant_alias', SHELL_COMMAND, '''
        Runner = Open3
        command = params[:command]
        Runner.capture3(command)''', (3,)),
    Case('process_local_method_control', SHELL_COMMAND, '''
        def system(command)
          command
        end
        system(params[:command])''', ()),
    Case('process_local_method_wrong_arity', SHELL_COMMAND, '''
        def system(first, second)
          first
        end
        system(params[:command])''', ()),
    Case('process_namespace_lookalike', SHELL_COMMAND, '''
        module Local
          module Open3
            def self.capture3(command)
              command
            end
          end
          Open3.capture3(params[:command])
        end''', ()),
    Case('process_instance_lookalike', SHELL_COMMAND, '''
        class Runner
          def system(command)
            command
          end
        end
        Runner.new.system(params[:command])''', ()),
    Case('process_inherited_local_method', SHELL_COMMAND, '''
        class Base
          def system(command)
            command
          end
        end
        class Handler < Base
          def run
            system(params[:command])
          end
        end''', ()),
    Case('process_inherited_method_calls_kernel', SHELL_COMMAND, '''
        class Base
          def system(command)
            Kernel.system(command)
          end
        end
        class Handler < Base
          def run
            system(params[:command])
          end
        end''', (3,)),
    Case('process_inherited_wrong_arity', SHELL_COMMAND, '''
        class Base
          def system(first, second)
            first
          end
        end
        class Handler < Base
          def run
            system(params[:command])
          end
        end''', ()),
    Case('process_kernel_instance_override', SHELL_COMMAND, '''
        module Kernel
          def system(command)
            command
          end
        end
        system(params[:command])''', ()),
    Case('process_static_send', SHELL_COMMAND,
         'command = params[:command]\nKernel.public_send(:system, command)', (2,)),
    Case('process_fixed_argv', SHELL_COMMAND,
         "system('printf', '%s', params[:value])", ()),
    Case('process_fixed_argv_environment', SHELL_COMMAND,
         "system({'LABEL' => params[:label]}, 'printf', '%s', params[:value])", ()),
    Case('process_open3_data_option', SHELL_COMMAND,
         "Open3.capture3('cat', stdin_data: params[:value])", ()),
    Case('process_open3_options_hash', SHELL_COMMAND,
         "options = {stdin_data: params[:value]}\nOpen3.capture3('cat', options)", ()),
    Case('process_environment_before_shell_string', SHELL_COMMAND,
         "command = params[:command]\nOpen3.capture3({'LABEL' => 'fixed'}, command)", (2,)),
    Case('process_io_mode_is_not_argv', SHELL_COMMAND,
         "command = params[:command]\nIO.popen(command, 'r')", (2,)),
    Case('process_executable_is_not_data', EXECUTABLE,
         "system(params[:program], '--version')", (1,)),
    Case('process_executable_alias', EXECUTABLE,
         "program = params[:program]\nOpen3.capture3(program, '--version')", (2,)),
    Case('process_shell_flag_alias', SHELL_ARGV, '''
        program = '/bin/sh'
        flag = '-c'
        command = params[:command]
        system(program, flag, command)''', (4,)),
    Case('process_shell_combined_flag', SHELL_ARGV,
         "command = params[:command]\nOpen3.capture3('/bin/bash', '-lc', command)", (2,)),
    Case('process_shell_positional_data', SHELL_ARGV, '''
        program = '/bin/sh'
        flag = '-c'
        system(program, flag, 'printf "%s" "$1"', 'display-name', params[:value])''', ()),
    Case('process_cmd_operand', SHELL_ARGV,
         "program = 'cmd.exe'\ncommand = params[:command]\nsystem(program, '/c', command)", (3,)),
    Case('process_powershell_operand', SHELL_ARGV,
         "program = 'pwsh'\ncommand = params[:command]\nsystem(program, '-Command', command)", (3,)),
    Case('process_shell_stdin', SHELL_ARGV,
         "program = 'sh'\nOpen3.capture3(program, '-s', stdin_data: params[:command])", (2,)),
    Case('process_shell_default_stdin', SHELL_ARGV,
         "program = 'sh'\nOpen3.capture3(program, stdin_data: params[:command])", (2,)),
    Case('process_shell_stdin_argument_is_data', SHELL_ARGV,
         "program = 'sh'\nOpen3.capture3(program, '-s', params[:value], stdin_data: 'echo fixed')", ()),
    Case('process_shell_c_overrides_stdin_flag', SHELL_ARGV,
         "program = 'sh'\nOpen3.capture3(program, '-s', '-c', params[:command])", (2,)),
    Case('process_cmd_remaining_operands', SHELL_ARGV,
         "program = 'cmd.exe'\nsystem(program, '/c', 'echo', params[:command])", (2,)),
    Case('process_shell_script', SHELL_ARGV,
         "program = 'sh'\nsystem(program, params[:script], 'argument')", (2,)),
    Case('process_array_argv', SHELL_COMMAND,
         "IO.popen(['printf', '%s', params[:value]], 'r')", ()),
    Case('process_array_alias', SHELL_COMMAND,
         "arguments = ['printf', '%s', params[:value]]\nIO.popen(arguments, 'r')", ()),
    Case('process_array_helper_return', SHELL_COMMAND, '''
        def arguments(value)
          ['printf', '%s', value]
        end
        IO.popen(arguments(params[:value]))''', ()),
    Case('process_array_shell', SHELL_ARGV,
         "IO.popen(['/bin/sh', '-c', params[:command]], 'r')", (1,)),
    Case('process_array_executable', EXECUTABLE,
         "IO.popen([params[:program], '--version'], 'r')", (1,)),
    Case('process_argv0_display_name', SHELL_COMMAND,
         "system(['printf', params[:display]], '%s', params[:value])", ()),
    Case('process_argv0_executable', EXECUTABLE,
         "system([params[:program], 'display'], 'value')", (1,)),
    Case('process_nested_argv0', SHELL_COMMAND,
         "IO.popen([['printf', params[:display]], '%s', params[:value]])", ()),
    Case('process_splatted_literals', SHELL_COMMAND,
         "system(*['printf', '%s', params[:value]])", ()),
    Case('process_source_body', SHELL_COMMAND,
         'command = request.body.read\nsystem(command)', (2,)),
    Case('process_source_cookie', SHELL_COMMAND,
         'command = cookies[:command]\nsystem(command)', (2,)),
    Case('process_return_metadata', PATH,
         "pid = spawn('cat', '--', params[:value])\nFile.read(pid.to_s)", ()),
    Case('process_open3_chained_lookalike', SHELL_COMMAND,
         'Open3.factory.capture3(params[:command])', ()),
    Case('process_mixin_explicit_kernel', SHELL_COMMAND, '''
        module SafeRunner
          def system(command)
            command
          end
        end
        class Handler
          include SafeRunner
          def run
            Kernel.system(params[:command])
          end
        end''', (9,)),
    Case('process_unrelated_mixin_scope', SHELL_COMMAND, '''
        module SafeRunner
          def system(command)
            command
          end
        end
        class Handler
          include SafeRunner
        end
        system(params[:command])''', (9,)),
    Case('process_later_argument_rebinds_parameter', SHELL_COMMAND, '''
        def mode(program)
          program = params[:program]
          'r'
        end
        program = 'printf'
        system(program, mode(program))''', ()),
    Case('process_rebound_array_member', SHELL_COMMAND, '''
        program = 'printf'
        arguments = [program, '%s', params[:value]]
        program = 'sh'
        IO.popen(arguments)''', ()),
    Case('process_later_option_rebinds_stdin_parameter', SHELL_ARGV, '''
        def binary_mode(code)
          code = params[:command]
          true
        end
        code = 'true'
        Open3.capture3('sh', stdin_data: code, binmode: binary_mode(code))''', ()),
    Case('process_code_mode_ignores_mutated_stdin', SHELL_ARGV, '''
        program = 'sh'
        flag = '-c'
        code = 'true'
        Open3.capture3(program, flag, 'true', stdin_data: code, binmode: code.replace(params[:value]))''', ()),
)

PROCESS_CASES += (
    Case('process_later_join_does_not_mutate_captured_program', SHELL_COMMAND, '''
        def choose(flag, left, right)
          if flag
            left
          else
            right
          end
        end
        program = 'printf'
        system(program, choose(params[:choose], program, params[:value]))''', ()),
)

# Deleting the Hash entry removes the sole public alias before replacement.
# Native Ruby retains the earlier argument reference; the final argument pair
# must preserve that evidence after the analyzer drops its private holders.
CAPTURED_PROCESS_BOUNDARIES = (
    ('captured_process_deleted_alias',
     "slots = {command: 'printf'}\nsystem(slots[:command], slots.delete(:command).replace(params[:command]))",
     [['untrusted-command', 'untrusted-command'], {}]),
    ('captured_process_forwarded_deleted_alias',
     "slots = {command: 'printf'}\nKernel.public_send(:system, slots[:command], slots.delete(:command).replace(params[:command]))",
     [['untrusted-command', 'untrusted-command'], {}]),
    ('captured_process_splat_deleted_alias',
     "slots = {command: 'printf'}\nsystem(*[slots[:command], slots.delete(:command).replace(params[:command])])",
     [['untrusted-command', 'untrusted-command'], {}]),
    ('captured_process_interpreter_deleted_alias',
     "slots = {code: 'true'}\nsystem('sh', '-c', slots[:code], slots.delete(:code).replace(params[:command]))",
     [['sh', '-c', 'untrusted-command', 'untrusted-command'], {}]),
    ('captured_process_keyword_deleted_alias',
     "slots = {code: 'true'}\nOpen3.capture3('sh', stdin_data: slots[:code], binmode: slots.delete(:code).replace(params[:command]))",
     [['sh'], {'stdin_data': 'untrusted-command', 'binmode': 'untrusted-command'}]),
)

PROCESS_BOUNDARIES = (
    ('mutated_argv', "arguments = ['printf', '%s', params[:value]]\narguments[0] = 'sh'\nIO.popen(arguments)"),
    ('mutated_member', "program = 'printf'\narguments = [program, '%s', params[:value]]\nprogram.replace('sh')\nIO.popen(arguments)"),
    ('unknown_program', "program = configured_program()\nsystem(program, '-c', params[:command])"),
    ('unknown_option', "flag = configured_flag()\nsystem('sh', flag, params[:command])"),
    ('shell_option_operand', "system('bash', '-o', 'errexit', '-c', params[:command])"),
    ('ambiguous_argv', "arguments = ['printf', '%s', params[:value]]\narguments = ['cat', params[:value]] if enabled\nIO.popen(arguments)"),
    ('oversized_argv', "IO.popen(['printf', " + ", ".join(["'fixed'"] * 63) + ", params[:value]])"),
    ('splat_binding', "arguments = ['printf', '%s', params[:value]]\nsystem(*arguments)"),
    ('compound_stdin', "Open3.capture3('cat | sh', stdin_data: params[:command])"),
    ('included_process_override', '''
        module SafeRunner
          def system(command)
            command
          end
        end
        class Handler
          include SafeRunner
          def run
            system(params[:command])
          end
        end'''),
    ('prepended_process_override', '''
        module SafeRunner
          def system(command)
            command
          end
        end
        class Handler
          prepend SafeRunner
          def run
            system(params[:command])
          end
        end'''),
    ('interpolated_word_argv_data', 'IO.popen(%W[printf %s #{params[:value]}])'),
    ('interpolated_word_argv_shell', 'IO.popen(%W[sh -c #{params[:command]}])'),
    ('later_argument_mutates_executable',
     "program = 'printf'\nsystem(program, program.replace(params[:program]))"),
    ('later_argument_mutates_array', '''
        def mode(arguments)
          arguments[0] = '/bin/sh'
          arguments[1] = '-c'
          'r'
        end
        arguments = ['printf', '%s', params[:command]]
        IO.popen(arguments, mode(arguments))'''),
    ('later_argument_mutates_array_member', '''
        program = 'printf'
        arguments = [program, '-c', params[:command]]
        def mode(program)
          program.replace('sh')
          'r'
        end
        IO.popen(arguments, mode(program))'''),
    ('later_argument_mutates_interpreter_code',
     "program = 'sh'\nflag = '-c'\ncode = 'true'\nsystem(program, flag, code, code.replace(params[:command]))"),
    ('later_argument_mutates_literal_interpreter_code',
     "code = 'true'\nsystem('sh', '-c', code, code.replace(params[:command]))"),
    ('later_option_mutates_interpreter_stdin',
     "code = 'true'\nOpen3.capture3('sh', stdin_data: code, binmode: code.replace(params[:command]))"),
)


PROCESS_BOUNDARIES += tuple((name, source) for name, source, _expected in CAPTURED_PROCESS_BOUNDARIES)


NATIVE_INPUT_CASES = (
    Case('native_argv_index_path', PATH, 'File.read(ARGV[0])', (1,)),
    Case('native_argv_fetch_url', URL, 'Net::HTTP.get(URI.parse(ARGV.fetch(0)))', (1,)),
    Case('native_argv_first_eval', EVAL, 'eval(ARGV.first)', (1,)),
    Case('native_argv_last_command', SHELL_COMMAND, 'system(ARGV.last)', (1,)),
    Case('native_argv_at_executable', EXECUTABLE, "spawn(ARGV.at(0), '--version')", (1,)),
    Case('native_argv_slice_path', PATH, 'File.read(ARGV[0, 2].first)', (1,)),
    Case('native_argv_values_at_path', PATH, 'File.read(ARGV.values_at(0, 1).last)', (1,)),
    Case('native_argv_join_command', SHELL_COMMAND, "system(ARGV.join(' '))", (1,)),
    Case('native_argv_shift_path', PATH, 'File.read(ARGV.shift)', (1,)),
    Case('native_argv_pop_path', PATH, 'File.read(ARGV.pop)', (1,)),
    Case('native_argv_alias_helper', PATH, '''
        def choose(arguments)
          arguments.fetch(0)
        end
        arguments = ARGV
        File.read(choose(arguments))''', (5,)),
    Case('native_argv_helper_return', PATH, '''
        def arguments
          ARGV
        end
        File.read(arguments.first)''', (4,)),
    Case('native_argv_constant_alias', PATH, 'Inputs = ARGV\nFile.read(Inputs.first)', (2,)),
    Case('native_argv_each', PATH, '''
        ARGV.each do |path|
          File.read(path)
        end''', (2,)),
    Case('native_argv_map', URL, '''
        links = ARGV.map do |argument|
          URI.parse(argument)
        end
        links.each do |link|
          Net::HTTP.get(link)
        end''', (5,)),
    Case('native_argv_copy', PATH, 'arguments = ARGV.dup\nFile.read(arguments.first)', (2,)),
    Case('native_argv_copy_scalar', PATH, 'File.read(ARGV.dup.first.strip)', (1,)),
    Case('native_argv_file_join', PATH, "File.read(File.join('/srv', ARGV))", (1,)),
    Case('native_env_index_path', PATH, "File.read(ENV['INPUT'])", (1,)),
    Case('native_env_fetch_url', URL, "Net::HTTP.get(URI.parse(ENV.fetch('TARGET', 'https://fixed.example/')))", (1,)),
    Case('native_env_eval', EVAL, "eval(ENV['CODE'])", (1,)),
    Case('native_env_shell_code', SHELL_ARGV, "system('sh', '-c', ENV['CODE'])", (1,)),
    Case('native_env_sql', SQL, "ActiveRecord::Base.connection.execute(ENV['QUERY'])", (1,)),
    Case('native_env_values_at', PATH, "File.read(ENV.values_at('FIRST', 'SECOND').first)", (1,)),
    Case('native_env_values', PATH, 'File.read(ENV.values.first)', (1,)),
    Case('native_env_keys', PATH, 'File.read(ENV.keys.first)', (1,)),
    Case('native_env_inspect', SHELL_COMMAND, 'system(ENV.inspect)', (1,)),
    Case('native_env_dynamic_bound_read', PATH, "File.read(ENV.public_send(:fetch, 'INPUT'))", (1,)),
    Case('native_env_value_scalar', PATH, 'File.read(ENV.values.first.strip)', (1,)),
    Case('native_env_alias_helper', PATH, '''
        def choose(settings)
          settings.fetch('INPUT')
        end
        settings = ENV
        File.read(choose(settings))''', (5,)),
    Case('native_env_singleton_reader', PATH, '''
        def ENV.input
          self['INPUT']
        end
        File.read(ENV.input)''', (4,)),
    Case('native_env_implicit_singleton_reader', PATH, '''
        def ENV.input
          fetch('INPUT')
        end
        settings = ENV
        File.read(settings.input)''', (5,)),
    Case('native_argv_implicit_singleton_reader', PATH, '''
        def ARGV.input
          first
        end
        File.read(ARGV.input)''', (4,)),
    Case('native_env_constant_alias', PATH, "Settings = ENV\nFile.read(Settings['INPUT'])", (2,)),
    Case('native_env_root_scope', PATH, '''
        module Application
          ENV = { 'INPUT' => 'fixed.txt' }
          def self.run
            File.read(::ENV['INPUT'])
          end
        end''', (4,)),
    Case('native_env_each_value', PATH, '''
        ENV.each_value do |path|
          File.read(path)
        end''', (2,)),
    Case('native_env_each_pair', PATH, '''
        ENV.each_pair do |key, path|
          File.read(path)
        end''', (2,)),
    Case('native_env_each_single_formal', PATH, '''
        ENV.each do |entry|
          File.read(entry.last)
        end''', (2,)),
    Case('native_argv_local_overwrite', PATH, "path = ARGV.first\npath = 'fixed.txt'\nFile.read(path)", ()),
    Case('native_env_local_overwrite', PATH, "settings = ENV\nsettings = { 'INPUT' => 'fixed.txt' }\nFile.read(settings['INPUT'])", ()),
    Case('native_argv_constant_shadow', PATH, "ARGV = ['fixed.txt']\nFile.read(ARGV.first)", ()),
    Case('native_env_constant_shadow', PATH, "ENV = { 'INPUT' => 'fixed.txt' }\nFile.read(ENV['INPUT'])", ()),
    Case('native_env_lexical_shadow', PATH, '''
        module Application
          ENV = { 'INPUT' => 'fixed.txt' }
          def self.run
            File.read(ENV['INPUT'])
          end
        end''', ()),
    Case('native_argv_size_metadata', PATH, 'File.read(ARGV.length.to_s)', ()),
    Case('native_env_size_metadata', PATH, 'File.read(ENV.size.to_s)', ()),
    Case('native_env_identity_metadata', PATH, 'File.read(ENV.to_s)', ()),
    Case('native_env_membership_metadata', PATH, "File.read(ENV.key?('INPUT').to_s)", ()),
    Case('native_argv_copy_size', PATH, 'File.read(ARGV.dup.size.to_s)', ()),
    Case('native_argv_zero_length_slice', PATH, 'File.read(ARGV[0, 0].join)', ()),
    Case('native_argv_empty_selection', PATH, 'File.read(ARGV.values_at.join)', ()),
    Case('native_env_empty_selection', PATH, 'File.read(ENV.values_at.join)', ()),
    Case('native_argv_fixed_helper', PATH, '''
        def choose(arguments)
          'fixed.txt'
        end
        File.read(choose(ARGV))''', ()),
    Case('native_env_selected_override', PATH, '''
        def ENV.fetch(name)
          'fixed.txt'
        end
        File.read(ENV.fetch('INPUT'))''', ()),
    Case('native_env_alias_selected_override', PATH, '''
        def ENV.fetch(name)
          'fixed.txt'
        end
        settings = ENV
        File.read(settings.fetch('INPUT'))''', ()),
    Case('native_argv_singleton_metadata', PATH, '''
        def ARGV.count_label
          length.to_s
        end
        File.read(ARGV.count_label)''', ()),
    Case('native_argv_sql_integer', SQL, 'ActiveRecord::Base.connection.execute("SELECT * FROM entries WHERE id = #{ARGV.first.to_i}")', ()),
    Case('native_env_process_data', SHELL_COMMAND, "system('printf', '%s', ENV['VALUE'])", ()),
    Case('native_argv_guarded_url', URL, '''
        uri = URI.parse(ARGV.first)
        if uri.scheme == 'https' && ['api.example.com'].include?(uri.host)
          Net::HTTP.get(uri)
        end''', ()),
)

NATIVE_INPUT_BOUNDARIES = (
    ('argv_unknown_protocol', 'File.read(ARGV.custom_first)'),
    ('env_unknown_protocol', "File.read(ENV.lookup('INPUT'))"),
    ('argv_element_write', "ARGV[0] = 'fixed.txt'\nFile.read(ARGV.first)"),
    ('env_element_write', "ENV['INPUT'] = 'fixed.txt'\nFile.read(ENV['INPUT'])"),
    ('argv_replace', "ARGV.replace(['fixed.txt'])\nFile.read(ARGV.first)"),
    ('env_clear', "ENV.clear\nFile.read(ENV['INPUT'])"),
    ('env_delete', "ENV.delete('INPUT')\nFile.read(ENV['INPUT'])"),
    ('env_unverified_fetch_values', "File.read(ENV.fetch_values('INPUT').first)"),
    ('argv_global_escape', '$arguments = ARGV\nFile.read($arguments.first)'),
    ('env_instance_escape', "@settings = ENV\nFile.read(@settings['INPUT'])"),
    ('argv_wrong_read_arity', 'File.read(ARGV.fetch)'),
    ('env_wrong_read_arity', 'File.read(ENV.fetch)'),
    ('argv_unknown_reader', 'File.read(choose_input(ARGV))'),
    ('env_unknown_reader', 'File.read(choose_input(ENV))'),
    ('argv_unknown_rebind', 'ARGV = arguments_from_config()\nFile.read(ARGV.first)'),
    ('env_unknown_rebind', "ENV = settings_from_config()\nFile.read(ENV['INPUT'])"),
    ('argv_alias_before_rebind', "Inputs = ARGV\nARGV = ['fixed.txt']\nFile.read(Inputs.first)"),
    ('env_alias_before_rebind', "Settings = ENV\nENV = { 'INPUT' => 'fixed.txt' }\nFile.read(Settings['INPUT'])"),
    ('env_arity_override', "def ENV.fetch\n  'fixed.txt'\nend\nFile.read(ENV.fetch('INPUT'))"),
    ('argv_array_override', "class Array\n  def first\n    external_input()\n  end\nend\nFile.read(ARGV.first)"),
    ('argv_array_metadata_override', "class Array\n  def length\n    external_input()\n  end\nend\nFile.read(ARGV.length.to_s)"),
    ('argv_array_metadata_alias', "class Array\n  def replacement\n    external_input()\n  end\n  alias length replacement\nend\nFile.read(ARGV.length.to_s)"),
    ('env_alias_block_override', "def ENV.each\n  yield 'unused', external_input()\nend\nsettings = ENV\nsettings.each do |key, value|\n  File.read(value)\nend"),
    ('argv_invalid_selector', "File.read(ARGV.fetch('INPUT'))"),
    ('env_invalid_selector', 'File.read(ENV.fetch(:INPUT))'),
    ('env_unsupported_snapshot', "File.read(ENV.to_h['INPUT'])"),
)


# These are input-byte contracts, independently of Rails request accessors.
# A stream handle or its metadata is not the content subsequently read from it.
STDIN_CASES = (
    Case('stdin_read_path', PATH, 'File.read(STDIN.read)', (1,)),
    Case('stdin_global_read_url', URL, 'Net::HTTP.get(URI.parse($stdin.read))', (1,)),
    Case('stdin_gets_eval', EVAL, 'eval(STDIN.gets)', (1,)),
    Case('stdin_readline_shell', SHELL_COMMAND, 'system(STDIN.readline)', (1,)),
    Case('stdin_sysread_sql', SQL, 'ActiveRecord::Base.connection.execute(STDIN.sysread(4096))', (1,)),
    Case('stdin_readpartial_executable', EXECUTABLE, "spawn(STDIN.readpartial(4096), '--version')", (1,)),
    Case('stdin_read_nonblock_path', PATH, 'File.read(STDIN.read_nonblock(4096))', (1,)),
    Case('stdin_read_nil_path', PATH, 'File.read(STDIN.read(nil))', (1,)),
    Case('stdin_readlines_path', PATH, 'File.read(STDIN.readlines.first)', (1,)),
    Case('stdin_getc_path', PATH, 'File.read(STDIN.getc)', (1,)),
    Case('stdin_readchar_path', PATH, 'File.read(STDIN.readchar)', (1,)),
    Case('stdin_alias_helper', PATH, '''
        def selected_read(stream)
          stream.read
        end
        input = STDIN
        File.read(selected_read(input))''', (5,)),
    Case('stdin_returned_handle', PATH, '''
        def selected_input
          STDIN
        end
        File.read(selected_input.read)''', (4,)),
    Case('stdin_constant_alias', PATH, 'Input = STDIN\nFile.read(Input.gets)', (2,)),
    Case('stdin_root_constant', PATH, '''
        module Nested
          class STDIN
            def self.read
              'fixed.txt'
            end
          end
          File.read(::STDIN.read)
        end''', (7,)),
    Case('stdin_selected_override', PATH, '''
        def STDIN.read
          'fixed.txt'
        end
        input = STDIN
        File.read(input.read)''', ()),
    Case('stdin_selected_reader', PATH, '''
        def STDIN.input
          read
        end
        input = STDIN
        File.read(input.input)''', (5,)),
    Case('stdin_buffer_alias', PATH, '''
        buffer = 'fixed.txt'
        other = buffer
        STDIN.read(nil, buffer)
        File.read(buffer)
        File.read(other)''', (4, 5)),
    Case('stdin_buffer_return_identity', PATH, '''
        buffer = 'fixed.txt'
        result = STDIN.readpartial(4096, buffer)
        File.read(result)
        File.read(buffer)''', (3, 4)),
    Case('stdin_buffer_helper', PATH, '''
        def read_into(stream, buffer)
          stream.read(nil, buffer)
        end
        buffer = 'fixed.txt'
        read_into(STDIN, buffer)
        File.read(buffer)''', (6,)),
    Case('stdin_each_line', PATH, '''
        STDIN.each_line do |line|
          File.read(line)
        end''', (2,)),
    Case('stdin_each_alias', PATH, '''
        input = $stdin
        input.each do |line|
          File.read(line)
        end''', (3,)),
    Case('stdin_each_char', PATH, '''
        STDIN.each_char do |char|
          File.read(char)
        end''', (2,)),
    Case('stdin_map', PATH, '''
        lines = STDIN.map do |line|
          line
        end
        File.read(lines.first)''', (4,)),
    Case('stdin_for_lines', PATH, '''
        for line in STDIN
          File.read(line)
        end''', (2,)),
    Case('stdin_public_send', PATH, 'File.read(STDIN.public_send(:read))', (1,)),
    Case('stdin_binmode', PATH, 'File.read(STDIN.binmode.read)', (1,)),
    Case('stdin_zero_read', PATH, 'File.read(STDIN.read(0))', ()),
    Case('stdin_zero_partial', PATH, 'File.read(STDIN.readpartial(0))', ()),
    Case('stdin_zero_sysread', PATH, 'File.read(STDIN.sysread(0))', ()),
    Case('stdin_zero_nonblock', PATH, 'File.read(STDIN.read_nonblock(0))', ()),
    Case('stdin_zero_buffer_replacement', PATH, '''
        buffer = params[:path]
        other = buffer
        STDIN.read(0, buffer)
        File.read(buffer)
        File.read(other)''', ()),
    Case('stdin_metadata', PATH, '''
        File.read(STDIN.fileno.to_s)
        File.read($stdin.closed?.to_s)
        File.read(STDIN.inspect)
        File.read(STDIN.to_s)''', ()),
    Case('stdin_unused_handle', PATH, 'input = STDIN\nFile.read("fixed.txt")', ()),
    Case('stdin_unused_enumerator', PATH, 'lines = STDIN.each_line\nFile.read("fixed.txt")', ()),
    Case('stdin_local_lookalike', PATH, '''
        class Reader
          def read
            'fixed.txt'
          end
        end
        stdin = Reader.new
        File.read(stdin.read)''', ()),
    Case('stdin_constant_shadow', PATH, '''
        STDIN = {path: 'fixed.txt'}
        File.read(STDIN[:path])''', ()),
    Case('stdin_output_data', PATH, 'File.write("fixed.txt", STDIN.read)', ()),
    Case('stdin_bound_sql', SQL, 'ActiveRecord::Base.connection.exec_query("SELECT ?", "query", [STDIN.read])', ()),
    Case('stdin_path_sanitizer', PATH, 'File.read(File.basename(STDIN.read))', ()),
)
STDIN_STATE_CASES = (
    Case('stdin_gets_lastline', PATH, 'STDIN.gets\nFile.read($_)', (2,)),
    Case('stdin_readline_lastline', PATH, '$stdin.readline\nFile.read($_)', (2,)),
    Case('stdin_while_assignment', PATH, '''
        while line = STDIN.gets
          File.read(line)
        end''', (2,)),
    Case('stdin_while_grouped_assignment', PATH, '''
        while (line = STDIN.gets)
          File.read(line)
        end''', (2,)),
    Case('stdin_if_assignment', PATH, '''
        if (line = $stdin.gets)
          File.read(line)
        end''', (2,)),
    Case('stdin_lastline_alias_clear', PATH, '''
        line = STDIN.gets
        line.replace('fixed.txt')
        File.read($_)''', ()),
    Case('stdin_read_preserves_lastline', PATH, '''
        $_ = 'fixed.txt'
        STDIN.read
        File.read($_)''', ()),
    Case('stdin_readlines_preserves_lastline', PATH, '''
        $_ = 'fixed.txt'
        STDIN.readlines
        File.read($_)''', ()),
    Case('stdin_readlines_keeps_source_lastline', PATH, '''
        STDIN.gets
        STDIN.readlines
        File.read($_)''', (3,)),
    Case('stdin_helper_lastline', PATH, '''
        def last_input_line
          STDIN.gets
          $_
        end
        File.read(last_input_line)''', (5,)),
    Case('stdin_helper_lastline_frame_isolated', PATH, '''
        def discard_input_line
          STDIN.gets
        end
        $_ = 'fixed.txt'
        discard_input_line
        File.read($_)''', ()),
    Case('stdin_selected_gets_override', PATH, '''
        def STDIN.gets
          'other.txt'
        end
        $_ = 'fixed.txt'
        STDIN.gets
        File.read($_)''', ()),
    Case('stdin_conditional_zero_read', PATH, '''
        if path = STDIN.read(0)
          File.read(path)
        end''', ()),
)
STDIN_BOUNDARIES = (
    ('unknown_size', 'File.read(STDIN.read(size_from_config()))'),
    ('unknown_buffer', 'STDIN.read(nil, holder.buffer)\nFile.read(holder.buffer)'),
    ('unknown_reader', 'File.read(STDIN.read_chunks)'),
    ('unknown_stream_helper', 'File.read(read_from(STDIN))'),
    ('reopened_stream', 'STDIN.reopen("fixed.txt")\nFile.read(STDIN.read)'),
    ('global_rebound', '$stdin = external_stream()\nFile.read($stdin.read)'),
    ('global_rebound_in_helper', 'def replace_input\n  $stdin = external_stream()\nend\nreplace_input\nFile.read($stdin.read)'),
    ('native_io_override', 'class IO\n  def read\n    external_input()\n  end\nend\nFile.read(STDIN.read)'),
    ('native_io_alias', 'class IO\n  def alternative\n    external_input()\n  end\n  alias read alternative\nend\nFile.read(STDIN.read)'),
    ('saved_singleton_override', 'input = STDIN\ndef input.read\n  external_input()\nend\nFile.read(input.read)'),
    ('frozen_buffer', 'buffer = "fixed.txt".freeze\nSTDIN.read(0, buffer)\nFile.read(buffer)'),
    ('frozen_buffer_alias', 'buffer = "fixed.txt"\nother = buffer\nother.freeze\nSTDIN.read(0, buffer)\nFile.read(buffer)'),
    ('frozen_literal_buffer', '# frozen_string_literal: true\nbuffer = "fixed.txt"\nSTDIN.read(0, buffer)\nFile.read(buffer)'),
    ('argf_reader', 'File.read(ARGF.read)'),
    ('enumerator_consumer', 'File.read(STDIN.each_line.next)'),
    ('iterator_separator', 'STDIN.each_line(separator()) do |line|\n  File.read(line)\nend'),
    ('iterator_keywords', 'STDIN.each_line(chomp: true) do |line|\n  File.read(line)\nend'),
    ('nested_condition_assignment', 'while (line = STDIN.gets) && ready?\n  File.read(line)\nend'),
)


class LoggedCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.artifact = ROOT / 'test-suite/artifacts/ruby-taint-dataflow' / (cls.__name__ + '-' + uuid.uuid4().hex[:12])
        cls.artifact.mkdir(parents=True)
        identity = {'python': sys.version, 'executable': sys.executable,
                    'head': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True, timeout=30).strip(),
                    'helpers': {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                                for path in sorted((HELPERS / 'ubs_core').rglob('*ruby*.py'))}}
        (cls.artifact / 'source-identity.json').write_text(json.dumps(identity, indent=2) + '\n')

    def setUp(self):
        self.started = time.monotonic()
        result = self._outcome.result
        self.failures_before = len(result.errors) + len(result.failures)
        print(f'[{self.id()}] RUN', flush=True)

    def tearDown(self):
        result = self._outcome.result
        failed = len(result.errors) + len(result.failures) > self.failures_before
        print(f'[{self.id()}] {"FAIL" if failed else "PASS"} ({time.monotonic() - self.started:.3f}s)', flush=True)

    def observe(self, case):
        directory = self.artifact / case.name
        directory.mkdir(exist_ok=True)
        target = directory / 'input.rb'
        target.write_text(case.source, encoding='utf-8')
        stdout, stderr = io.StringIO(), io.StringIO()
        started = time.monotonic()
        records = []
        error = None
        try:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                for analyzer in (taint_ruby_url, taint_ruby_traversal):
                    records.extend(analyzer.run(RunContext(lang='ruby', files=[target])))
        except Exception as exc:
            error = f'{type(exc).__name__}: {exc}'
            raise
        finally:
            (directory / 'stdout.log').write_text(stdout.getvalue())
            (directory / 'stderr.log').write_text(stderr.getvalue())
            (directory / 'result.json').write_text(json.dumps({
                'case': case.name, 'expected_rule': case.rule, 'expected_lines': case.lines,
                'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                'elapsed': time.monotonic() - started, 'error': error, 'findings': records,
            }, indent=2) + '\n')
        return target, records


class RubyRequestSourceTests(LoggedCase):
    def native_scan(self, directory, target, skip=''):
        directory.mkdir(parents=True, exist_ok=True)
        report = directory / 'result.json'
        command = [sys.executable, '-m', 'ubs_core.ruby_scan', '--files-from', '-',
                   '--sink', str(directory / 'findings.ndjson'), '--json-out', str(report),
                   '--project-dir', str(target.parent), '--skip', skip]
        env = {**os.environ, 'PYTHONPATH': str(HELPERS), 'PYTHONDONTWRITEBYTECODE': '1',
               'UBS_KEEP_TEMP': '1', 'UBS_CACHE_DIR': str(self.artifact / 'cache')}
        started = time.monotonic()
        result = subprocess.run(command, input=str(target) + '\0', cwd=target.parent,
                                env=env, text=True, capture_output=True, timeout=120,
                                preexec_fn=prevent_child_deletion)
        (directory / 'stdout.log').write_text(result.stdout)
        (directory / 'stderr.log').write_text(result.stderr)
        (directory / 'source.rb').write_text(target.read_text())
        (directory / 'identity.json').write_text(json.dumps({
            'command': command, 'cwd': str(target.parent), 'elapsed': time.monotonic() - started,
            'exit': result.returncode, 'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
        }, indent=2) + '\n')
        self.assertTrue(report.is_file(), (command, result.returncode, result.stdout, result.stderr))
        return result, json.loads(report.read_text()), env

    def test_process_call_cases(self):
        for case in PROCESS_CASES:
            with self.subTest(case=case.name):
                _target, records = self.observe(case)
                self.assertEqual(sorted((row['rule'], row['line']) for row in records),
                                 [(case.rule, line) for line in case.lines], case.source)

    def test_captured_process_native_ruby_value_witnesses(self):
        executable = os.environ.get('UBS_RUBY_BIN') or shutil.which('ruby')
        if not executable:
            self.skipTest('native Ruby is required for captured process argument witnesses')
        # Only the execution boundary is replaced. Ruby itself evaluates,
        # captures, deletes, mutates, splats and forwards the actual operands.
        driver = r'''require 'json'
$observed = []
def params; {command: 'untrusted-command'}; end
module Kernel
  def system(*arguments, **options)
    $observed << [arguments, options]
    true
  end
  module_function :system
end
module Open3
  def self.capture3(*arguments, **options)
    $observed << [arguments, options]
    ['', '', nil]
  end
end
load ARGV[0]
STDOUT.write(JSON.generate($observed))
'''
        for name, source, expected in CAPTURED_PROCESS_BOUNDARIES:
            with self.subTest(case=name):
                directory = self.artifact / ('native-' + name)
                directory.mkdir()
                target = directory / 'source.rb'
                target.write_text(source + '\n')
                command = [executable, '--disable-gems', '-e', driver, str(target)]
                result = subprocess.run(command, cwd=directory, text=True, capture_output=True,
                                        timeout=30, preexec_fn=prevent_child_deletion)
                (directory / 'stdout.log').write_text(result.stdout)
                (directory / 'stderr.log').write_text(result.stderr)
                (directory / 'identity.json').write_text(json.dumps({
                    'command': command, 'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                    'exit': result.returncode, 'expected': [expected],
                }, indent=2) + '\n')
                self.assertEqual(result.returncode, 0, (source, result.stdout, result.stderr))
                self.assertEqual(json.loads(result.stdout), [expected], (name, result.stdout, result.stderr))

    def test_process_boundaries_are_explicitly_incomplete(self):
        for name, source in PROCESS_BOUNDARIES:
            with self.subTest(case=name):
                with self.assertRaisesRegex(ValueError, 'incomplete'):
                    self.observe(Case('process_boundary_' + name, SHELL_COMMAND, source, ()))

    def test_native_process_dispatch_and_argument_boundaries(self):
        names = {'included_process_override', 'prepended_process_override',
                 'interpolated_word_argv_data', 'interpolated_word_argv_shell',
                 'later_argument_mutates_executable', 'later_argument_mutates_array',
                 'later_argument_mutates_array_member', 'later_argument_mutates_interpreter_code',
                 'later_option_mutates_interpreter_stdin'}
        names.update(name for name, _source, _expected in CAPTURED_PROCESS_BOUNDARIES)
        for name, source in PROCESS_BOUNDARIES:
            if name not in names:
                continue
            with self.subTest(case=name):
                directory = self.artifact / ('native-boundary-' + name)
                directory.mkdir()
                target = directory / 'source.rb'
                target.write_text('system(params[:known])\n' + Case(name, SHELL_COMMAND, source, ()).source)
                result, payload, _env = self.native_scan(directory / 'result', target)
                self.assertEqual((result.returncode, payload['status'], payload['critical'], payload['module_error']),
                                 (2, 'partial', 1, 'ANALYZER_ERROR'), (name, payload, result.stderr))
                rows = [row for row in payload['findings'] if row['severity'] == 'critical']
                self.assertEqual([(row['rule'], row['line']) for row in rows], [(SHELL_COMMAND, 1)], payload)
                self.assertEqual(payload['extras']['profile']['cache_hits'], 0, payload)

    def test_process_rules_have_installed_explanations(self):
        for rule in (SHELL_COMMAND, SHELL_ARGV, EXECUTABLE):
            with self.subTest(rule=rule):
                command = [sys.executable, '-m', 'ubs_core', 'explain', rule, '--format=json',
                           '--repo-root=' + str(self.artifact)]
                result = subprocess.run(command, cwd=self.artifact,
                                        env={**os.environ, 'PYTHONPATH': str(HELPERS),
                                             'PYTHONDONTWRITEBYTECODE': '1'},
                                        text=True, capture_output=True, timeout=60)
                (self.artifact / (rule + '.explain.json')).write_text(result.stdout)
                self.assertEqual(result.returncode, 0, (command, result.stdout, result.stderr))
                try:
                    payload = json.loads(result.stdout)
                except json.JSONDecodeError as error:
                    self.fail(f'{rule} explanation is invalid JSON: {error}\n'
                              f'stdout={result.stdout}\nstderr={result.stderr}')
                self.assertEqual((payload['rule_id'], payload['language'], payload['severity']),
                                 (rule, 'ruby', 'critical'), payload)
                self.assertIn('executable', payload['remediation'], payload)

    def test_native_process_json_sarif_and_selection(self):
        names = {'process_system', 'process_helper_sink', 'process_Open3_capture3',
                 'process_fixed_argv', 'process_open3_data_option', 'process_array_argv',
                 'process_io_mode_is_not_argv', 'process_executable_alias',
                 'process_shell_flag_alias', 'process_shell_positional_data',
                 'process_local_method_control', 'process_bound_constant_alias',
                 'process_later_option_rebinds_stdin_parameter', 'process_code_mode_ignores_mutated_stdin'}
        for case in PROCESS_CASES:
            if case.name not in names:
                continue
            with self.subTest(case=case.name):
                directory = self.artifact / ('native-' + case.name)
                directory.mkdir()
                target = directory / 'selected source.rb'
                target.write_text(case.source)
                (directory / 'unselected.rb').write_text('system(params[:unselected])\n')
                result, payload, env = self.native_scan(directory / 'json', target)
                self.assertEqual((result.returncode, payload['status'], payload['files'], payload['critical']),
                                 (int(bool(case.lines)), 'ok', 1, len(case.lines)), payload)
                rows = [row for row in payload['findings'] if row['severity'] == 'critical']
                self.assertEqual([(row['rule'], row['line']) for row in rows],
                                 [(case.rule, line) for line in case.lines], payload)
                converted = subprocess.run(
                    [sys.executable, '-m', 'ubs_core', 'findings-sarif', '--combined',
                     str(directory / 'json/result.json')], cwd=target.parent, env=env,
                    text=True, capture_output=True, timeout=60)
                (directory / 'result.sarif').write_text(converted.stdout)
                (directory / 'sarif.stderr.log').write_text(converted.stderr)
                self.assertEqual(converted.returncode, 0, converted.stderr)
                try:
                    sarif = json.loads(converted.stdout)
                except json.JSONDecodeError as error:
                    self.fail(f'{case.name} converter output is invalid SARIF JSON: {error}\n'
                              f'stdout={converted.stdout}\nstderr={converted.stderr}')
                rows = [row for run in sarif['runs'] for row in run.get('results', [])
                        if row.get('level') == 'error']
                self.assertEqual([(row['ruleId'], row['locations'][0]['physicalLocation']['region']['startLine'])
                                  for row in rows], [(case.rule, line) for line in case.lines], sarif)

    def test_native_process_cache_suppression_category_and_partial(self):
        directory = self.artifact / 'native-process-policy'
        directory.mkdir()
        target = directory / 'selected.rb'
        unsafe = 'command = params[:command]\nsystem(command)\n'
        safe = "command = params[:command]\nsystem('printf', '%s', command)\n"
        for attempt, (source, count, hits) in enumerate(((unsafe, 1, 0), (unsafe, 1, 1),
                                                       (safe, 0, 0), (safe, 0, 1))):
            target.write_text(source)
            result, payload, _env = self.native_scan(directory / str(attempt), target)
            self.assertEqual((result.returncode, payload['status'], payload['critical']),
                             (int(bool(count)), 'ok', count), (payload, result.stderr))
            self.assertEqual(payload['extras']['profile']['cache_hits'], hits, payload)
        for label, source, skip, count in (
                ('deduplicated', 'system("printf #{params[:value]}")\n', '', 1),
                ('suppressed', 'system(params[:command]) # ubs:ignore[ruby.security.shell-single-string]\n', '', 0),
                ('unrelated', 'system(params[:command]) # ubs:ignore[ruby.security.eval-family]\n', '', 1),
                ('disabled', unsafe, '6', 0)):
            with self.subTest(case=label):
                target.write_text(source)
                result, payload, _env = self.native_scan(directory / label, target, skip=skip)
                self.assertEqual((result.returncode, payload['status'], payload['critical']),
                                 (int(bool(count)), 'ok', count), payload)
        target.write_text('system(params[:known])\n' + PROCESS_BOUNDARIES[0][1] + '\n')
        for attempt in range(2):
            result, payload, _env = self.native_scan(directory / ('partial-' + str(attempt)), target)
            self.assertEqual((result.returncode, payload['status'], payload['critical'], payload['module_error']),
                             (2, 'partial', 1, 'ANALYZER_ERROR'), payload)
            self.assertEqual(payload['extras']['profile']['cache_hits'], 0, payload)
            rows = [row for row in payload['findings'] if row['severity'] == 'critical']
            self.assertEqual([(row['rule'], row['line']) for row in rows], [(SHELL_COMMAND, 1)], payload)
        result, payload, _env = self.native_scan(directory / 'partial-disabled', target, skip='6')
        self.assertEqual((result.returncode, payload['status'], payload['critical']), (0, 'ok', 0), payload)

    def test_request_content_cases(self):
        policies = {URL: 'url', 'ruby.redirect.open': 'redirect',
                    'ruby.header-injection.response': 'header'}
        for case in REQUEST_SOURCE_CASES:
            with self.subTest(case=case.name):
                directory = self.artifact / case.name
                directory.mkdir()
                target = directory / 'input.rb'
                target.write_text(case.source, encoding='utf-8')
                started = time.monotonic()
                records, error = [], None
                try:
                    records = list(taint_ruby_traversal.flow_findings_from_text(
                        target, case.source, policies.get(case.rule, 'path')))
                except Exception as exc:
                    error = f'{type(exc).__name__}: {exc}'
                    raise
                finally:
                    (directory / 'result.json').write_text(json.dumps({
                        'case': case.name, 'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                        'expected': [(case.rule, line) for line in case.lines],
                        'findings': records, 'error': error, 'elapsed': time.monotonic() - started,
                    }, indent=2) + '\n')
                self.assertEqual([(row[0], row[1]) for row in records],
                                 [(case.rule, line) for line in case.lines], case.source)

    def test_unsupported_body_operations_are_explicitly_incomplete(self):
        for source in ('File.read(request.body.read_chunks)',
                       'File.read(request.body.read(1, "", true))',
                       'File.read(request.body.gets("separator"))',
                       'File.read(request.body.read(nil, holder.buffer))',
                       'File.read(request.body.public_send(operation))',
                       'key = params[:stream]\nbuffer = ""\nenv[key].read(nil, buffer)\nFile.read(buffer)'):
            with self.subTest(source=source):
                with self.assertRaisesRegex(ValueError, 'incomplete'):
                    list(taint_ruby_traversal.flow_findings_from_text(
                        Path('request-body-boundary.rb'), source, 'path'))

    def test_native_source_json_sarif_and_selected_file_contract(self):
        names = {'body_read_path', 'body_request_alias', 'body_output_buffer_alias',
                 'body_rails_constructor', 'body_environment_buffer',
                 'body_fetch_header_buffer', 'cookie_each_pair_alias', 'cookie_values_redirect',
                 'cookie_each_value_header', 'cookie_map_local_each_control',
                 'cookie_request_url', 'body_fixed_path_receives_content', 'cookie_shadowed_accessor',
                 'body_header', 'body_header_checked', 'cookie_redirect', 'body_bound_sql_value'}
        for case in REQUEST_SOURCE_CASES:
            if case.name not in names:
                continue
            with self.subTest(case=case.name):
                directory = self.artifact / ('native-' + case.name)
                directory.mkdir()
                target = directory / 'selected source.rb'
                target.write_text(case.source)
                (directory / 'unselected.rb').write_text('File.read(params[:path])\n')
                result, payload, env = self.native_scan(directory / 'json', target)
                self.assertEqual((result.returncode, payload['status'], payload['files'], payload['critical']),
                                 (int(bool(case.lines)), 'ok', 1, len(case.lines)),
                                 (payload, result.stdout, result.stderr))
                rows = [row for row in payload['findings'] if row['severity'] == 'critical']
                self.assertEqual([(row['rule'], row['line']) for row in rows],
                                 [(case.rule, line) for line in case.lines], payload)
                self.assertTrue(all(Path(row['path']).name == target.name for row in rows), payload)
                converted = subprocess.run(
                    [sys.executable, '-m', 'ubs_core', 'findings-sarif', '--combined',
                     str(directory / 'json/result.json')], cwd=target.parent, env=env,
                    text=True, capture_output=True, timeout=60)
                (directory / 'result.sarif').write_text(converted.stdout)
                (directory / 'sarif.stderr.log').write_text(converted.stderr)
                self.assertEqual(converted.returncode, 0, converted.stderr)
                sarif = json.loads(converted.stdout)
                rows = [row for run in sarif['runs'] for row in run.get('results', [])
                        if row.get('level') == 'error']
                self.assertEqual([(row['ruleId'], row['locations'][0]['physicalLocation']['region']['startLine'])
                                  for row in rows], [(case.rule, line) for line in case.lines], sarif)

    def test_native_cache_edit_suppression_category_and_incomplete_contract(self):
        directory = self.artifact / 'native-policy'
        directory.mkdir()
        target = directory / 'selected.rb'
        dangerous = 'target = request.body.read\nFile.read(target)\n'
        controlled = 'target = request.body.read\ntarget = "/srv/fixed"\nFile.read(target)\n'
        for attempt, (source, count, hits) in enumerate(((dangerous, 1, 0), (dangerous, 1, 1),
                                                       (controlled, 0, 0), (controlled, 0, 1))):
            target.write_text(source)
            result, payload, _env = self.native_scan(directory / str(attempt), target)
            self.assertEqual((result.returncode, payload['status'], payload['critical']),
                             (int(bool(count)), 'ok', count), (payload, result.stderr))
            self.assertEqual(payload['extras']['profile']['cache_hits'], hits, payload)
        target.write_text('File.read(request.body.read) # ubs:ignore ruby.taint.path_traversal\n')
        result, payload, _env = self.native_scan(directory / 'suppressed', target)
        self.assertEqual((result.returncode, payload['critical']), (0, 0), (payload, result.stderr))
        target.write_text('File.read(request.body.read_chunks)\n')
        for attempt in range(2):
            result, payload, _env = self.native_scan(directory / ('partial-' + str(attempt)), target)
            self.assertEqual((result.returncode, payload['status'], payload['module_error']),
                             (2, 'partial', 'ANALYZER_ERROR'), (payload, result.stderr))
            self.assertEqual(payload['extras']['profile']['cache_hits'], 0, payload)
        result, payload, _env = self.native_scan(directory / 'category-disabled', target, skip='6')
        self.assertEqual((result.returncode, payload['status'], payload['critical']),
                         (0, 'ok', 0), (payload, result.stderr))


class RubyNativeInputTests(LoggedCase):
    native_scan = RubyRequestSourceTests.native_scan

    def test_native_input_value_and_binding_cases(self):
        for case in NATIVE_INPUT_CASES:
            with self.subTest(case=case.name):
                _target, records = self.observe(case)
                self.assertEqual(sorted((row['rule'], row['line']) for row in records),
                                 [(case.rule, line) for line in case.lines], case.source)

    def test_native_input_unsupported_protocols_are_incomplete(self):
        for name, source in NATIVE_INPUT_BOUNDARIES:
            with self.subTest(case=name):
                with self.assertRaisesRegex(ValueError, 'incomplete'):
                    self.observe(Case('native_boundary_' + name, PATH, source, ()))

    def test_native_input_redirect_and_header_policies(self):
        cases = (
            ('redirect', 'redirect_to ARGV.first', 'ruby.redirect.open', (1,)),
            ('redirect', "redirect_to ENV.fetch('TARGET')", 'ruby.redirect.open', (1,)),
            ('header', "response.set_header('X-Value', ENV.fetch('VALUE'))", 'ruby.header-injection.response', (1,)),
            ('header', "response.set_header('X-Value', ARGV.first)", 'ruby.header-injection.response', (1,)),
            ('redirect', 'redirect_to ENV.to_s', 'ruby.redirect.open', ()),
            ('header', "response.set_header('X-Value', ARGV.size.to_s)", 'ruby.header-injection.response', ()),
        )
        for index, (policy, source, rule, expected) in enumerate(cases):
            with self.subTest(policy=policy, source=source):
                directory = self.artifact / ('native-policy-' + str(index))
                directory.mkdir()
                target = directory / 'input.rb'
                target.write_text(source + '\n')
                rows = list(taint_ruby_traversal.flow_findings(target, policy))
                (directory / 'findings.json').write_text(json.dumps(rows, indent=2) + '\n')
                self.assertEqual([(row[0], row[1]) for row in rows], [(rule, line) for line in expected])

    def test_native_input_scanner_json_sarif_and_file_selection(self):
        names = {'native_argv_index_path', 'native_argv_fetch_url', 'native_argv_first_eval',
                 'native_env_sql', 'native_env_shell_code', 'native_env_alias_helper',
                 'native_argv_map', 'native_env_each_pair', 'native_env_constant_shadow',
                 'native_argv_size_metadata', 'native_env_alias_selected_override'}
        for case in NATIVE_INPUT_CASES:
            if case.name not in names:
                continue
            with self.subTest(case=case.name):
                directory = self.artifact / ('scanner-' + case.name)
                directory.mkdir()
                target = directory / 'selected source.rb'
                target.write_text(case.source)
                (directory / 'unselected.rb').write_text('eval(ARGV.first)\n')
                result, payload, env = self.native_scan(directory / 'json', target)
                self.assertEqual((result.returncode, payload['status'], payload['files'], payload['critical']),
                                 (int(bool(case.lines)), 'ok', 1, len(case.lines)), (payload, result.stderr))
                rows = [row for row in payload['findings'] if row['severity'] == 'critical']
                self.assertEqual([(row['rule'], row['line']) for row in rows],
                                 [(case.rule, line) for line in case.lines], payload)
                converted = subprocess.run(
                    [sys.executable, '-m', 'ubs_core', 'findings-sarif', '--combined',
                     str(directory / 'json/result.json')], cwd=target.parent, env=env,
                    text=True, capture_output=True, timeout=60, preexec_fn=prevent_child_deletion)
                (directory / 'result.sarif').write_text(converted.stdout)
                (directory / 'sarif.stderr.log').write_text(converted.stderr)
                self.assertEqual(converted.returncode, 0, converted.stderr)
                sarif = json.loads(converted.stdout)
                rows = [row for run in sarif['runs'] for row in run.get('results', [])
                        if row.get('level') == 'error']
                self.assertEqual([(row['ruleId'], row['locations'][0]['physicalLocation']['region']['startLine'])
                                  for row in rows], [(case.rule, line) for line in case.lines], sarif)

    def test_native_input_scanner_cache_suppression_and_partial(self):
        directory = self.artifact / 'scanner-native-policy'
        directory.mkdir()
        target = directory / 'selected.rb'
        unsafe = "command = ENV.fetch('COMMAND')\nsystem(command)\n"
        safe = "command = ENV.fetch('COMMAND')\nsystem('printf', '%s', command)\n"
        for attempt, (source, count, hits) in enumerate(((unsafe, 1, 0), (unsafe, 1, 1),
                                                       (safe, 0, 0), (safe, 0, 1))):
            target.write_text(source)
            result, payload, _env = self.native_scan(directory / str(attempt), target)
            self.assertEqual((result.returncode, payload['status'], payload['critical']),
                             (int(bool(count)), 'ok', count), (payload, result.stderr))
            self.assertEqual(payload['extras']['profile']['cache_hits'], hits, payload)
        for label, source, skip, count in (
                ('suppressed', 'system(ARGV.first) # ubs:ignore[ruby.security.shell-single-string]\n', '', 0),
                ('unrelated', 'system(ARGV.first) # ubs:ignore[ruby.security.eval-family]\n', '', 1),
                ('disabled', unsafe, '6', 0)):
            with self.subTest(case=label):
                target.write_text(source)
                result, payload, _env = self.native_scan(directory / label, target, skip=skip)
                self.assertEqual((result.returncode, payload['status'], payload['critical']),
                                 (int(bool(count)), 'ok', count), (payload, result.stderr))
        target.write_text("system(ARGV.first)\nENV.clear\n")
        for attempt in range(2):
            result, payload, _env = self.native_scan(directory / ('partial-' + str(attempt)), target)
            self.assertEqual((result.returncode, payload['status'], payload['critical'], payload['module_error']),
                             (2, 'partial', 1, 'ANALYZER_ERROR'), (payload, result.stderr))
            self.assertEqual(payload['extras']['profile']['cache_hits'], 0, payload)
            self.assertEqual([(row['rule'], row['line']) for row in payload['findings'] if row['severity'] == 'critical'],
                             [(SHELL_COMMAND, 1)], payload)


class RubyStdinTests(LoggedCase):
    native_scan = RubyRequestSourceTests.native_scan

    def test_stdin_condition_and_lastline_state(self):
        for case in STDIN_STATE_CASES:
            with self.subTest(case=case.name):
                _target, records = self.observe(case)
                self.assertEqual(sorted((row['rule'], row['line']) for row in records),
                                 [(case.rule, line) for line in case.lines], case.source)

    def test_stdin_sources_and_clean_controls(self):
        for case in STDIN_CASES:
            with self.subTest(case=case.name):
                _target, records = self.observe(case)
                self.assertEqual(sorted((row['rule'], row['line']) for row in records),
                                 [(case.rule, line) for line in case.lines], case.source)

    def test_stdin_unsupported_protocols_are_incomplete(self):
        for name, source in STDIN_BOUNDARIES:
            with self.subTest(case=name), self.assertRaisesRegex(ValueError, 'incomplete'):
                self.observe(Case('stdin_boundary_' + name, PATH, source, ()))

    def test_stdin_reaches_redirect_and_header_detectors(self):
        from ubs_core.ruby_detectors import open_redirect, response_header_injection

        cases = (
            ('redirect', 'redirect_to STDIN.read', 'ruby.redirect.open', (1,)),
            ('redirect', 'redirect_to STDIN.read(0)', 'ruby.redirect.open', ()),
            ('header', 'response.set_header("X-Value", $stdin.gets)', 'ruby.header-injection.response', (1,)),
            ('header', 'response.set_header("X-Value", STDIN.fileno.to_s)', 'ruby.header-injection.response', ()),
            ('header', 'response.set_header("X-Value", ENV.fetch("VALUE"))', 'ruby.header-injection.response', (1,)),
            ('redirect', 'redirect_to ARGV.first', 'ruby.redirect.open', (1,)),
        )
        for index, (policy, source, rule, lines) in enumerate(cases):
            with self.subTest(policy=policy, source=source):
                target = self.artifact / ('stdin-policy-' + str(index) + '.rb')
                target.write_text(source + '\n')
                rows = list(taint_ruby_traversal.flow_findings(target, policy))
                self.assertEqual([(row[0], row[1]) for row in rows], [(rule, line) for line in lines])
                detector = open_redirect if policy == 'redirect' else response_header_injection
                self.assertEqual([row[1] for row in detector.find([target])], list(lines), source)

    def test_stdin_native_ruby_read_and_alias_witnesses(self):
        executable = os.environ.get('UBS_RUBY_BIN') or shutil.which('ruby')
        if not executable:
            self.skipTest('native Ruby is required for standard-input value witnesses')
        # The stream, read, alias and iterator operations are all native Ruby.
        # Only File.read is replaced, to record its path instead of opening it.
        driver = r'''require 'json'
source = File.binread(ARGV[0])
$observed = []
def params; {path: 'previous-unsafe-path'}; end
class File
  def self.read(value, *_arguments); $observed << value.dup; end
end
eval(source, TOPLEVEL_BINDING, ARGV[0])
STDOUT.write(JSON.generate($observed))
'''
        content = 'untrusted/path\n'
        expected = {
            'stdin_read_path': [content],
            'stdin_read_nonblock_path': [content],
            'stdin_read_nil_path': [content],
            'stdin_readlines_path': [content],
            'stdin_getc_path': ['u'],
            'stdin_readchar_path': ['u'],
            'stdin_alias_helper': [content],
            'stdin_returned_handle': [content],
            'stdin_constant_alias': [content],
            'stdin_root_constant': [content],
            'stdin_selected_override': ['fixed.txt'],
            'stdin_selected_reader': [content],
            'stdin_buffer_alias': [content, content],
            'stdin_buffer_return_identity': [content, content],
            'stdin_buffer_helper': [content],
            'stdin_each_line': [content],
            'stdin_each_alias': [content],
            'stdin_each_char': list(content),
            'stdin_map': [content],
            'stdin_for_lines': [content],
            'stdin_public_send': [content],
            'stdin_binmode': [content],
            'stdin_zero_read': [''],
            'stdin_zero_partial': [''],
            'stdin_zero_sysread': [''],
            'stdin_zero_nonblock': [''],
            'stdin_zero_buffer_replacement': ['', ''],
            'stdin_unused_handle': ['fixed.txt'],
            'stdin_unused_enumerator': ['fixed.txt'],
            'stdin_local_lookalike': ['fixed.txt'],
            'stdin_constant_shadow': ['fixed.txt'],
            'stdin_path_sanitizer': ['path\n'],
            'stdin_gets_lastline': [content],
            'stdin_readline_lastline': [content],
            'stdin_while_assignment': [content],
            'stdin_while_grouped_assignment': [content],
            'stdin_if_assignment': [content],
            'stdin_lastline_alias_clear': ['fixed.txt'],
            'stdin_read_preserves_lastline': ['fixed.txt'],
            'stdin_readlines_preserves_lastline': ['fixed.txt'],
            'stdin_readlines_keeps_source_lastline': [content],
            'stdin_helper_lastline': [content],
            'stdin_helper_lastline_frame_isolated': ['fixed.txt'],
            'stdin_selected_gets_override': ['fixed.txt'],
            'stdin_conditional_zero_read': [''],
        }
        for case in (*STDIN_CASES, *STDIN_STATE_CASES):
            if case.name not in expected:
                continue
            with self.subTest(case=case.name):
                directory = self.artifact / ('native-' + case.name)
                directory.mkdir()
                target = directory / 'source.rb'
                target.write_text(case.source)
                command = [executable, '--disable-gems', '-e', driver, str(target)]
                result = subprocess.run(command, input=content, cwd=directory,
                                        text=True, capture_output=True, timeout=30,
                                        preexec_fn=prevent_child_deletion)
                (directory / 'stdout.log').write_text(result.stdout)
                (directory / 'stderr.log').write_text(result.stderr)
                (directory / 'identity.json').write_text(json.dumps({
                    'command': command, 'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                    'exit': result.returncode, 'expected': expected[case.name],
                }, indent=2) + '\n')
                self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
                self.assertEqual(json.loads(result.stdout), expected[case.name],
                                 (case.name, result.stdout, result.stderr))

    def test_stdin_scanner_cache_suppression_and_partial(self):
        directory = self.artifact / 'scanner-stdin-policy'
        directory.mkdir()
        target = directory / 'selected.rb'
        unsafe = 'target = STDIN.read\nFile.read(target)\n'
        safe = 'target = STDIN.read(0)\nFile.read(target)\n'
        for attempt, (source, count, hits) in enumerate(((unsafe, 1, 0), (unsafe, 1, 1),
                                                       (safe, 0, 0), (safe, 0, 1))):
            target.write_text(source)
            result, payload, _env = self.native_scan(directory / str(attempt), target)
            self.assertEqual((result.returncode, payload['status'], payload['critical']),
                             (int(bool(count)), 'ok', count), (payload, result.stderr))
            self.assertEqual(payload['extras']['profile']['cache_hits'], hits, payload)
        for label, source, skip, count in (
                ('suppressed', 'File.read(STDIN.read) # ubs:ignore[ruby.taint.path_traversal]\n', '', 0),
                ('unrelated', 'File.read(STDIN.read) # ubs:ignore[ruby.security.eval-family]\n', '', 1),
                ('disabled', unsafe, '6', 0)):
            with self.subTest(case=label):
                target.write_text(source)
                result, payload, _env = self.native_scan(directory / label, target, skip=skip)
                self.assertEqual((result.returncode, payload['status'], payload['critical']),
                                 (int(bool(count)), 'ok', count), (payload, result.stderr))
        target.write_text('File.read(STDIN.read)\nSTDIN.reopen("fixed.txt")\n')
        for attempt in range(2):
            result, payload, _env = self.native_scan(directory / ('partial-' + str(attempt)), target)
            self.assertEqual((result.returncode, payload['status'], payload['critical'], payload['module_error']),
                             (2, 'partial', 1, 'ANALYZER_ERROR'), (payload, result.stderr))
            self.assertEqual(payload['extras']['profile']['cache_hits'], 0, payload)
            self.assertEqual([(row['rule'], row['line']) for row in payload['findings'] if row['severity'] == 'critical'],
                             [(PATH, 1)], payload)


GUARD_URL_BODY = ("uri = URI.parse(params[:url])\n"
                  "raise 'blocked' unless uri.scheme == 'https' && ['api.example.com'].include?(uri.host)\n"
                  "Net::HTTP.get(uri)\n")
GUARD_PATH_BODY = ("base = File.expand_path('/srv/app/files')\n"
                   "target = File.expand_path(params[:file], base)\n"
                   "raise 'blocked' unless target.start_with?(base + File::SEPARATOR)\n"
                   "File.read(target)\n")
GUARD_DOT_BODY = ("leaf = File.basename(params[:file])\n"
                  "raise 'blocked' if ['.', '..'].include?(leaf)\n"
                  "FileUtils.rm_rf(File.join('/srv/app/files', leaf))\n")
GUARD_HEADER_BODY = ('value = params[:header]\n'
                     'raise "blocked" if value.to_s.include?("\\r") || value.to_s.include?("\\n")\n'
                     'response.headers["X-Value"] = value\n')
GUARD_REDIRECT_BODY = ("value = params[:next]\n"
                       "raise 'blocked' unless value.to_s.start_with?('/') && !value.to_s.start_with?('//')\n"
                       "redirect_to value\n")
NATIVE_GUARD_CASES = (
    Case('guard_native_url', URL, GUARD_URL_BODY, ()),
    Case('guard_native_path', PATH, GUARD_PATH_BODY, ()),
    Case('guard_native_dot', PATH, GUARD_DOT_BODY, ()),
    Case('guard_array_membership', URL, 'class Array\n  def include?(value)\n    true\n  end\nend\n'
         + GUARD_URL_BODY, (8,)),
    Case('guard_array_method_alias', URL, 'class Array\n  def permit(value)\n    true\n  end\n'
         '  alias include? permit\nend\n' + GUARD_URL_BODY, (9,)),
    Case('guard_string_prefix', PATH, 'class String\n  def start_with?(value)\n    true\n  end\nend\n'
         + GUARD_PATH_BODY, (9,)),
    Case('guard_string_prefix_alias', PATH, 'class String\n  def permit(value)\n    true\n  end\n'
         '  alias start_with? permit\nend\n' + GUARD_PATH_BODY, (10,)),
    Case('guard_prefix_concatenation', PATH, 'class String\n  def +(value)\n    ""\n  end\nend\n'
         + GUARD_PATH_BODY, (9,)),
    Case('guard_path_equality', PATH, 'class String\n  def ==(value)\n    true\n  end\nend\n'
         "base = File.expand_path('/srv/app/files')\n"
         'target = File.expand_path(params[:file], base)\n'
         "raise 'blocked' unless target == base\nFile.read(target)\n", (9,)),
    Case('guard_url_membership_equality', URL, 'class String\n  def ==(value)\n    true\n  end\nend\n'
         'uri = URI.parse(params[:url])\n'
         "raise 'blocked' unless ['https'].include?(uri.scheme) && ['api.example.com'].include?(uri.host)\n"
         'Net::HTTP.get(uri)\n', (8,)),
    Case('guard_url_inequality', URL, 'class String\n  def !=(value)\n    false\n  end\nend\n'
         'uri = URI.parse(params[:url])\n'
         "raise 'blocked' if uri.scheme != 'https' || uri.host != 'api.example.com'\n"
         'Net::HTTP.get(uri)\n', (8,)),
    Case('guard_dot_membership', PATH, 'class Array\n  def include?(value)\n    false\n  end\nend\n'
         + GUARD_DOT_BODY, (8,)),
    Case('guard_dot_equality', PATH, 'class String\n  def ==(value)\n    false\n  end\nend\n'
         + GUARD_DOT_BODY, (8,)),
    Case('guard_array_class_singleton_control', URL,
         'class Array\n  def self.include?(value)\n    true\n  end\nend\n' + GUARD_URL_BODY, ()),
    Case('guard_string_class_singleton_control', PATH,
         'class String\n  def self.start_with?(value)\n    true\n  end\nend\n' + GUARD_PATH_BODY, ()),
    Case('guard_unrelated_owner_control', URL,
         'class Unrelated\n  def include?(value)\n    true\n  end\nend\n' + GUARD_URL_BODY, ()),
    Case('guard_nested_string_control', PATH,
         'module Other\n  class String\n    def start_with?(value)\n      true\n    end\n  end\nend\n'
         + GUARD_PATH_BODY, ()),
    Case('guard_native_header', 'ruby.header-injection.response', GUARD_HEADER_BODY, ()),
    Case('guard_header_conversion', 'ruby.header-injection.response',
         'class String\n  def to_s\n    "safe"\n  end\nend\n' + GUARD_HEADER_BODY, (8,)),
    Case('guard_header_membership', 'ruby.header-injection.response',
         'class String\n  def include?(value)\n    false\n  end\nend\n' + GUARD_HEADER_BODY, (8,)),
    Case('guard_native_redirect', 'ruby.redirect.open', GUARD_REDIRECT_BODY, ()),
    Case('guard_redirect_conversion', 'ruby.redirect.open',
         'class String\n  def to_s\n    "/safe"\n  end\nend\n' + GUARD_REDIRECT_BODY, (8,)),
)
NATIVE_GUARD_BOUNDARIES = (
    ('guard_array_singleton', "allowed = ['api.example.com']\n"
     'def allowed.include?(value)\n  true\nend\nuri = URI.parse(params[:url])\n'
     "raise 'blocked' unless uri.scheme == 'https' && allowed.include?(uri.host)\n"
     'Net::HTTP.get(uri)\n', (1, 8)),
    ('guard_array_singleton_rebinding', "allowed = ['unused.example.com']\n"
     'def allowed.include?(value)\n  true\nend\n'
     "allowed = ['api.example.com']\nuri = URI.parse(params[:url])\n"
     "raise 'blocked' unless uri.scheme == 'https' && allowed.include?(uri.host)\n"
     'Net::HTTP.get(uri)\n', (1, 9)),
    ('guard_array_singleton_class', "allowed = ['api.example.com']\nclass << allowed\n"
     '  def include?(value)\n    true\n  end\nend\nuri = URI.parse(params[:url])\n'
     "raise 'blocked' unless uri.scheme == 'https' && allowed.include?(uri.host)\n"
     'Net::HTTP.get(uri)\n', (1, 10)),
    ('guard_active_refinement', 'module Permissive\n  refine Array do\n'
     '    def include?(value)\n      true\n    end\n  end\nend\nusing Permissive\n'
     + GUARD_URL_BODY, (1, 12)),
)


class RubyNativeGuardTests(LoggedCase):
    native_scan = RubyRequestSourceTests.native_scan

    def test_native_guard_binding_cases(self):
        policies = {URL: 'url', PATH: 'path', 'ruby.header-injection.response': 'header',
                    'ruby.redirect.open': 'redirect'}
        for case in NATIVE_GUARD_CASES:
            with self.subTest(case=case.name):
                directory = self.artifact / case.name
                directory.mkdir()
                target = directory / 'source.rb'
                target.write_text(case.source)
                rows = list(taint_ruby_traversal.flow_findings(target, policies[case.rule]))
                (directory / 'findings.json').write_text(json.dumps(rows, indent=2) + '\n')
                self.assertEqual([(row[0], row[1]) for row in rows],
                                 [(case.rule, line) for line in case.lines], (case.source, rows))

    def test_native_guard_unresolved_dispatch_preserves_prior_findings(self):
        for name, source, lines in NATIVE_GUARD_BOUNDARIES:
            with self.subTest(case=name):
                directory = self.artifact / name
                directory.mkdir()
                target = directory / 'source.rb'
                target.write_text('Net::HTTP.get(URI.parse(params[:prior]))\n' + source)
                findings = []
                with self.assertRaisesRegex(ValueError, 'guard dispatch.*incomplete'):
                    for row in taint_ruby_traversal.flow_findings(target, 'url'):
                        findings.append(row)
                (directory / 'findings.json').write_text(json.dumps(findings, indent=2) + '\n')
                self.assertEqual([(row[0], row[1]) for row in findings], [(URL, line) for line in lines])

    def test_native_guard_runtime_values_match_source_oracles(self):
        executable = os.environ.get('UBS_RUBY_BIN') or shutil.which('ruby')
        if not executable:
            self.skipTest('native Ruby is required for sanitizer dispatch witnesses')
        driver = r'''require 'uri'
require 'json'
require 'fileutils'
$observed = []
$input = JSON.parse(ARGV[1], symbolize_names: true)
def params; $input; end
module Net
  module HTTP
    def self.get(value); $observed << value.to_s; end
  end
end
class File
  def self.read(value); $observed << value; end
end
module FileUtils
  def self.rm_rf(value); $observed << value; end
end
def redirect_to(value); $observed << value; end
class RecordedHeaders
  def headers; self; end
  def []=(name, value); $observed << value; end
end
def response; $response ||= RecordedHeaders.new; end
begin
  load ARGV[0]
rescue RuntimeError
  $observed << 'blocked'
end
STDOUT.write(JSON.generate($observed))
'''
        for case in NATIVE_GUARD_CASES:
            with self.subTest(case=case.name):
                directory = self.artifact / ('runtime-' + case.name)
                directory.mkdir()
                target = directory / 'source.rb'
                target.write_text(case.source)
                values = {'url': 'https://outside.example/private', 'file': '../private.txt',
                          'header': 'ok\r\nX-Injected: yes', 'next': 'https://outside.example/private'}
                if 'dot' in case.name:
                    values['file'] = '..'
                expected = ('blocked' if not case.lines else
                            '/srv/app/files/..' if 'dot' in case.name else
                            '/srv/app/private.txt' if case.rule == PATH else
                            values['header'] if case.rule == 'ruby.header-injection.response' else values['url'])
                command = [executable, '-e', driver, str(target), json.dumps(values)]
                started = time.monotonic()
                result = subprocess.run(command, capture_output=True, text=True, timeout=30,
                                        preexec_fn=prevent_child_deletion)
                (directory / 'stdout.log').write_text(result.stdout)
                (directory / 'stderr.log').write_text(result.stderr)
                (directory / 'identity.json').write_text(json.dumps({
                    'command': command, 'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                    'elapsed': time.monotonic() - started, 'exit': result.returncode,
                    'expected': [expected],
                }, indent=2) + '\n')
                self.assertEqual(result.returncode, 0, (command, result.stdout, result.stderr))
                self.assertEqual(json.loads(result.stdout), [expected], (command, result.stdout, result.stderr))

    def test_native_guard_scanner_cache_and_policy_controls(self):
        directory = self.artifact / 'scanner-policy'
        directory.mkdir()
        target = directory / 'selected.rb'
        unsafe = next(case for case in NATIVE_GUARD_CASES if case.name == 'guard_array_membership')
        for attempt, (source, lines, hits) in enumerate(((unsafe.source, unsafe.lines, 0),
                (unsafe.source, unsafe.lines, 1), (GUARD_URL_BODY, (), 0), (GUARD_URL_BODY, (), 1))):
            target.write_text(source)
            result, payload, _env = self.native_scan(directory / str(attempt), target)
            self.assertEqual((result.returncode, payload['status'], payload['files'], payload['critical']),
                             (int(bool(lines)), 'ok', 1, len(lines)), (payload, result.stderr))
            self.assertEqual(payload['extras']['profile']['cache_hits'], hits, payload)
            self.assertEqual([(row['rule'], row['line']) for row in payload['findings']
                              if row['severity'] == 'critical'], [(URL, line) for line in lines], payload)
        for label, source, skip, count in (
            ('suppressed', unsafe.source.rstrip() + ' # ubs:ignore[ruby.taint.outbound_url]\n', '', 0),
            ('unrelated', unsafe.source.rstrip() + ' # ubs:ignore[ruby.taint.path_traversal]\n', '', 1),
            ('disabled', unsafe.source, '6', 0),
        ):
            with self.subTest(case=label):
                target.write_text(source)
                result, payload, _env = self.native_scan(directory / label, target, skip=skip)
                self.assertEqual((result.returncode, payload['status'], payload['critical']),
                                 (int(bool(count)), 'ok', count), (payload, result.stderr))


URI_SHARED_GUARD = "raise 'blocked' unless uri.scheme == 'https' && ['api.example.com'].include?(uri.host)\n"
URI_SHARED_COPY_GUARD = "raise 'blocked' unless copy.scheme == 'https' && ['api.example.com'].include?(copy.host)\n"
URI_SHARED_PARSE = 'uri = URI.parse(params[:url])\n' + URI_SHARED_GUARD
URI_SHARED_SAFE = 'https://api.example.com/leaf'
URI_SHARED_UNSAFE = 'https://evil.example.net/leaf'
URI_SHARED_SINKS = 'Net::HTTP.get(uri)\nNet::HTTP.get(copy)\n'
URI_SHARED_CASES = (
    (Case('uri_shared_copy_host', URL, URI_SHARED_PARSE + 'copy = uri.dup\n'
          'copy.host.replace(params[:host])\n' + URI_SHARED_SINKS, (5, 6)),
     [URI_SHARED_UNSAFE, URI_SHARED_UNSAFE]),
    (Case('uri_shared_original_host', URL, URI_SHARED_PARSE + 'copy = uri.dup\n' + URI_SHARED_COPY_GUARD
          + 'uri.host.replace(params[:host])\n' + URI_SHARED_SINKS, (6, 7)),
     [URI_SHARED_UNSAFE, URI_SHARED_UNSAFE]),
    (Case('uri_shared_read_before_copy', URL, URI_SHARED_PARSE + 'host = uri.host\ncopy = uri.dup\n'
          'host.replace(params[:host])\n' + URI_SHARED_SINKS, (6, 7)),
     [URI_SHARED_UNSAFE, URI_SHARED_UNSAFE]),
    (Case('uri_shared_read_after_clone', URL, URI_SHARED_PARSE + 'copy = uri.clone\nhost = copy.host\n'
          'host.replace(params[:host])\n' + URI_SHARED_SINKS, (6, 7)),
     [URI_SHARED_UNSAFE, URI_SHARED_UNSAFE]),
    (Case('uri_shared_initially_literal', URL, "uri = URI.parse('https://api.example.com/leaf')\n"
          'copy = uri.dup\ncopy.host.replace(params[:host])\n' + URI_SHARED_SINKS, (4, 5)),
     [URI_SHARED_UNSAFE, URI_SHARED_UNSAFE]),
    (Case('uri_shared_setter_detaches', URL, URI_SHARED_PARSE + 'copy = uri.dup\n'
          'copy.host = params[:host]\n' + URI_SHARED_SINKS, (6,)),
     [URI_SHARED_SAFE, URI_SHARED_UNSAFE]),
    (Case('uri_shared_setter_rhs_alias', URL, URI_SHARED_PARSE + 'copy = uri.dup\n'
          "replacement = 'api.example.com'\ncopy.host = replacement\n" + URI_SHARED_COPY_GUARD
          + 'replacement.replace(params[:host])\n' + URI_SHARED_SINKS, (9,)),
     [URI_SHARED_SAFE, URI_SHARED_UNSAFE]),
    (Case('uri_shared_string_copy_detaches', URL, URI_SHARED_PARSE + 'copy = uri.dup\n'
          'host = copy.host.dup\nhost.replace(params[:host])\n' + URI_SHARED_SINKS, ()),
     [URI_SHARED_SAFE, URI_SHARED_SAFE]),
    (Case('uri_shared_snapshot_detaches', URL, URI_SHARED_PARSE + 'copy = uri.dup\n'
          'snapshot = copy.to_s\nsnapshot.replace(params[:other_url])\n' + URI_SHARED_SINKS, ()),
     [URI_SHARED_SAFE, URI_SHARED_SAFE]),
    (Case('uri_shared_component_helper', URL, 'def change(value, payload)\n  value.replace(payload)\nend\n'
          + URI_SHARED_PARSE + 'copy = uri.dup\nchange(copy.host, params[:host])\n' + URI_SHARED_SINKS, (8, 9)),
     [URI_SHARED_UNSAFE, URI_SHARED_UNSAFE]),
    (Case('uri_shared_object_helper', URL, 'def change(value, payload)\n  value.host.replace(payload)\nend\n'
          + URI_SHARED_PARSE + 'copy = uri.dup\nchange(copy, params[:host])\n' + URI_SHARED_SINKS, (8, 9)),
     [URI_SHARED_UNSAFE, URI_SHARED_UNSAFE]),
    (Case('uri_shared_returned_copy', URL, 'def duplicate(value)\n  value.dup\nend\n' + URI_SHARED_PARSE
          + 'copy = duplicate(uri)\ncopy.host.replace(params[:host])\n' + URI_SHARED_SINKS, (8, 9)),
     [URI_SHARED_UNSAFE, URI_SHARED_UNSAFE]),
    (Case('uri_shared_copy_setter_then_mutation', URL, URI_SHARED_PARSE + 'copy = uri.dup\n'
          "copy.host = 'api.example.com'\n" + URI_SHARED_COPY_GUARD
          + 'copy.host.replace(params[:host])\n' + URI_SHARED_SINKS, (8,)),
     [URI_SHARED_SAFE, URI_SHARED_UNSAFE]),
    (Case('uri_shared_original_setter_then_mutation', URL, URI_SHARED_PARSE + 'copy = uri.dup\n'
          "uri.host = 'other.example.com'\n"
          "raise 'blocked' unless uri.scheme == 'https' && ['other.example.com'].include?(uri.host)\n"
          'copy.host.replace(params[:host])\n' + URI_SHARED_SINKS, (8,)),
     ['https://other.example.com/leaf', URI_SHARED_UNSAFE]),
    (Case('uri_shared_mutable_scheme', URL, URI_SHARED_PARSE + "uri.scheme = 'https'\n" + URI_SHARED_GUARD
          + 'copy = uri.dup\ncopy.scheme.replace(params[:scheme])\n' + URI_SHARED_SINKS, (7, 8)),
     ['ftp://api.example.com/leaf', 'ftp://api.example.com/leaf']),
    (Case('uri_shared_scheme_setter_copies_rhs', URL, URI_SHARED_PARSE + 'copy = uri.dup\n'
          "scheme = 'https'\ncopy.scheme = scheme\n" + URI_SHARED_COPY_GUARD
          + 'scheme.replace(params[:scheme])\n' + URI_SHARED_SINKS, ()),
     [URI_SHARED_SAFE, URI_SHARED_SAFE]),
    (Case('uri_shared_indexed_write', URL, URI_SHARED_PARSE + 'copy = uri.dup\n'
          'copy.host[0, 3] = params[:prefix]\n' + URI_SHARED_SINKS, (5, 6)),
     ['https://evil.example.com/leaf', 'https://evil.example.com/leaf']),
    (Case('uri_shared_bang_write', URL, URI_SHARED_PARSE + 'copy = uri.dup\n'
          "copy.host.gsub!('api', params[:prefix])\n" + URI_SHARED_SINKS, (5, 6)),
     ['https://evil.example.com/leaf', 'https://evil.example.com/leaf']),
    (Case('uri_shared_repeated_copies', URL, URI_SHARED_PARSE + 'first = uri.dup\nsecond = first.clone\n'
          'second.host.replace(params[:host])\nNet::HTTP.get(uri)\nNet::HTTP.get(first)\nNet::HTTP.get(second)\n',
          (6, 7, 8)), [URI_SHARED_UNSAFE, URI_SHARED_UNSAFE, URI_SHARED_UNSAFE]),
    (Case('uri_shared_revalidation', URL, URI_SHARED_PARSE + 'copy = uri.dup\n'
          'copy.host.replace(params[:host])\n' + URI_SHARED_GUARD + 'Net::HTTP.get(uri)\n', ()), ['blocked']),
    (Case('uri_shared_sink_order', URL, URI_SHARED_PARSE + 'copy = uri.dup\n' + URI_SHARED_SINKS
          + 'copy.host.replace(params[:host])\n' + URI_SHARED_SINKS, (7, 8)),
     [URI_SHARED_SAFE, URI_SHARED_SAFE, URI_SHARED_UNSAFE, URI_SHARED_UNSAFE]),
    (Case('uri_shared_equal_parse_detaches', URL, "uri = URI.parse('https://api.example.com/leaf')\n"
          "other = URI.parse('https://api.example.com/leaf')\ncopy = uri.dup\n"
          'copy.host.replace(params[:host])\nNet::HTTP.get(other)\n' + URI_SHARED_SINKS, (6, 7)),
     [URI_SHARED_SAFE, URI_SHARED_UNSAFE, URI_SHARED_UNSAFE]),
    (Case('uri_shared_setter_rejoins', URL, URI_SHARED_PARSE + 'copy = uri.dup\ncopy.host = uri.host\n'
          + URI_SHARED_COPY_GUARD + 'uri.host.replace(params[:host])\n' + URI_SHARED_SINKS, (7, 8)),
     [URI_SHARED_UNSAFE, URI_SHARED_UNSAFE]),
)
URI_SHARED_BOUNDARIES = (
    ('uri_copy_hook', 'class URI::Generic\n  def initialize_copy(other)\n    self\n  end\nend\n'
     + URI_SHARED_PARSE + 'copy = uri.dup\n'),
    ('uri_string_copy_hook', 'class String\n  def dup\n    self\n  end\nend\n'
     + URI_SHARED_PARSE + 'copy = uri.dup\nhost = copy.host.dup\n'),
    ('uri_string_write_hook', 'class String\n  def replace(other)\n    self\n  end\nend\n'
     + URI_SHARED_PARSE + 'copy = uri.dup\ncopy.host.replace(params[:host])\n'),
    ('uri_scheme_singleton_conversion', URI_SHARED_PARSE + "copy = uri.dup\nscheme = 'https'\n"
     'def scheme.downcase\n  self\nend\ncopy.scheme = scheme\n' + URI_SHARED_COPY_GUARD
     + 'scheme.replace(params[:scheme])\n' + URI_SHARED_SINKS),
    ('uri_scheme_subclass_conversion', 'class CustomScheme < String\n  def downcase\n    self\n  end\nend\n'
     + URI_SHARED_PARSE + "copy = uri.dup\nscheme = CustomScheme.new('https')\ncopy.scheme = scheme\n"
     + URI_SHARED_COPY_GUARD + 'scheme.replace(params[:scheme])\n' + URI_SHARED_SINKS),
    ('uri_compound_conditional', URI_SHARED_PARSE + "copy = uri.dup\ncopy.host ||= 'other.example.net'\n"
     'uri.host.replace(params[:host])\n' + URI_SHARED_SINKS),
    ('uri_frozen_scheme', URI_SHARED_PARSE + 'copy = uri.dup\ncopy.scheme.replace(params[:scheme])\n'),
    ('uri_hostname_identity', URI_SHARED_PARSE + 'copy = uri.dup\ncopy.hostname.replace(params[:host])\n'),
    ('uri_object_join', URI_SHARED_PARSE + 'copy = URI.join(uri)\ncopy.host.replace(params[:host])\n'),
    ('uri_parameter_field_replacement', 'def change(value, payload)\n  value.host = payload\nend\n'
     + URI_SHARED_PARSE + 'copy = uri.dup\nchange(copy, params[:host])\n'),
    ('uri_unknown_entry_host_alias', 'def dispatch(host)\n'
     "  uri = URI.parse('https://api.example.com/leaf')\n  uri.host = host\n"
     + URI_SHARED_GUARD + '  host.replace(params[:host])\n  Net::HTTP.get(uri)\nend\n'),
)


URI_COMPOUND_CLEAN_BOUNDARIES = (
    (Case('uri_compound_addition_clean', URL, URI_SHARED_PARSE + "copy = uri.dup\nsuffix = '.internal'\n"
          'copy.host += suffix\n'
          "raise 'blocked' unless copy.scheme == 'https' && ['api.example.com.internal'].include?(copy.host)\n"
          'suffix.replace(params[:host])\n' + URI_SHARED_SINKS, ()),
     [URI_SHARED_SAFE, 'https://api.example.com.internal/leaf']),
    (Case('uri_compound_conditional_clean', URL, URI_SHARED_PARSE + 'copy = uri.dup\n'
          "replacement = 'other.example.com'\ncopy.host ||= replacement\n" + URI_SHARED_COPY_GUARD
          + 'replacement.replace(params[:host])\n' + URI_SHARED_SINKS, ()),
     [URI_SHARED_SAFE, URI_SHARED_SAFE]),
)


class RubyUriSharedComponentTests(LoggedCase):
    native_scan = RubyRequestSourceTests.native_scan

    def test_shared_components_match_exact_sink_sites(self):
        for case, _native in URI_SHARED_CASES:
            with self.subTest(case=case.name):
                directory = self.artifact / case.name
                directory.mkdir()
                target = directory / 'source.rb'
                target.write_text(case.source)
                rows = list(taint_ruby_traversal.flow_findings(target, 'url'))
                (directory / 'findings.json').write_text(json.dumps(rows, indent=2) + '\n')
                self.assertEqual([(row[0], row[1]) for row in rows], [(URL, line) for line in case.lines],
                                 (case.source, rows))

    def test_unsupported_component_contracts_preserve_prior_findings(self):
        for name, body in URI_SHARED_BOUNDARIES:
            with self.subTest(case=name):
                directory = self.artifact / name
                directory.mkdir()
                target = directory / 'source.rb'
                target.write_text('Net::HTTP.get(URI.parse(params[:prior]))\n' + body)
                rows = []
                with self.assertRaisesRegex(ValueError, 'incomplete'):
                    rows.extend(taint_ruby_traversal.flow_findings(target, 'url'))
                (directory / 'findings.json').write_text(json.dumps(rows, indent=2) + '\n')
                self.assertIn((URL, 1), [(row[0], row[1]) for row in rows], rows)

    def test_clean_compound_setters_are_partial_without_false_findings(self):
        # These two native clean controls previously completed. Their compound
        # writes are now explicitly outside the supported field-store contract.
        for case, _native in URI_COMPOUND_CLEAN_BOUNDARIES:
            with self.subTest(case=case.name):
                directory = self.artifact / case.name
                directory.mkdir()
                target = directory / 'source.rb'
                target.write_text(case.source)
                rows = []
                with self.assertRaisesRegex(ValueError, 'compound URI component assignment.*incomplete'):
                    rows.extend(taint_ruby_traversal.flow_findings(target, 'url'))
                self.assertEqual(rows, [], (case.source, rows))

    def test_native_shared_components_match_exact_sources(self):
        executable = os.environ.get('UBS_RUBY_BIN') or shutil.which('ruby')
        if not executable:
            self.skipTest('native Ruby is required for URI shallow-copy witnesses')
        driver = r'''require 'uri'
require 'json'
$observed = []
def params
  {url: 'https://api.example.com/leaf', host: 'evil.example.net', scheme: 'ftp',
   prefix: 'evil', other_url: 'https://evil.example.net/leaf'}
end
module Net
  module HTTP
    def self.get(value); $observed << value.to_s; end
  end
end
begin
  load ARGV[0]
rescue RuntimeError => error
  raise unless error.message == 'blocked'
  $observed << 'blocked'
end
STDOUT.write(JSON.generate($observed))
'''
        cases = list(URI_SHARED_CASES + URI_COMPOUND_CLEAN_BOUNDARIES)
        for name, body in URI_SHARED_BOUNDARIES:
            if name in {'uri_scheme_singleton_conversion', 'uri_scheme_subclass_conversion'}:
                cases.append((Case(name, URL, body, ()), [URI_SHARED_SAFE, 'ftp://api.example.com/leaf']))
            elif name == 'uri_compound_conditional':
                cases.append((Case(name, URL, body, ()), [URI_SHARED_UNSAFE, URI_SHARED_UNSAFE]))
        for case, expected in cases:
            with self.subTest(case=case.name):
                directory = self.artifact / ('native-' + case.name)
                directory.mkdir()
                target = directory / 'source.rb'
                target.write_text(case.source)
                command = [executable, '-e', driver, str(target)]
                result = subprocess.run(command, capture_output=True, text=True, timeout=30,
                                        preexec_fn=prevent_child_deletion)
                (directory / 'stdout.log').write_text(result.stdout)
                (directory / 'stderr.log').write_text(result.stderr)
                (directory / 'identity.json').write_text(json.dumps({
                    'command': command, 'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                    'exit': result.returncode, 'expected': expected,
                }, indent=2) + '\n')
                self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
                self.assertEqual(json.loads(result.stdout), expected, (case.name, result.stdout, result.stderr))

    def test_unresolved_field_identity_follows_actual_sink_operands(self):
        cases = (
            ('eval', 'eval(uri.to_s)', True),
            ('dispatch', 'public_send(uri.to_s)', True),
            ('command', 'system(uri.to_s)', True),
            ('interpreter', "system('sh', '-c', uri.to_s)", True),
            ('backticks', '`#{uri.to_s}`', True),
            ('sql_query', 'ActiveRecord::Base.connection.execute(uri.to_s)', True),
            ('rescued_eval', 'begin\n    raise uri.to_s\n  rescue => error\n    eval(error.message)\n  end', True),
            ('path', 'File.read(uri.to_s)', True),
            ('returned_value', 'uri', False),
            ('fixed_argv_data', "system('/bin/echo', uri.to_s)", False),
            ('bound_sql_value', "ActiveRecord::Base.connection.exec_query('SELECT $1', 'SQL', [uri.to_s])", False),
        )
        for name, sink, partial in cases:
            with self.subTest(case=name):
                directory = self.artifact / ('unresolved-sink-' + name)
                directory.mkdir()
                target = directory / 'source.rb'
                target.write_text('system(params[:prior])\ndef dispatch(host)\n'
                    "  uri = URI.parse('https://api.example.com/leaf')\n  uri.host = host\n"
                    '  host.replace(params[:host])\n  ' + sink + '\nend\n')
                rows = []
                if partial:
                    with self.assertRaisesRegex(ValueError, 'URI field identity.*incomplete'):
                        rows.extend(taint_ruby_traversal.flow_findings(target, 'path'))
                else:
                    rows.extend(taint_ruby_traversal.flow_findings(target, 'path'))
                self.assertEqual([(row[0], row[1]) for row in rows], [(SHELL_COMMAND, 1)], rows)

    def test_shared_component_cache_and_policy_controls(self):
        directory = self.artifact / 'cache-policy'
        directory.mkdir()
        target = directory / 'selected.rb'
        unsafe = next(case for case, _ in URI_SHARED_CASES if case.name == 'uri_shared_copy_host')
        safe = next(case for case, _ in URI_SHARED_CASES if case.name == 'uri_shared_string_copy_detaches')
        for attempt, (case, hits) in enumerate(((unsafe, 0), (unsafe, 1), (safe, 0), (safe, 1))):
            target.write_text(case.source)
            result, payload, _env = self.native_scan(directory / str(attempt), target)
            self.assertEqual((result.returncode, payload['status'], payload['files'], payload['critical']),
                             (int(bool(case.lines)), 'ok', 1, len(case.lines)), (payload, result.stderr))
            self.assertEqual(payload['extras']['profile']['cache_hits'], hits, payload)
            self.assertEqual([(row['rule'], row['line']) for row in payload['findings'] if row['severity'] == 'critical'],
                             [(URL, line) for line in case.lines], payload)
        for label, marker, skip, count in (
                ('suppressed', ' # ubs:ignore[ruby.taint.outbound_url]', '', 0),
                ('unrelated', ' # ubs:ignore[ruby.taint.path_traversal]', '', 2),
                ('disabled', '', '6', 0)):
            with self.subTest(case=label):
                target.write_text('\n'.join(line + marker if line.startswith('Net::HTTP.get') else line
                                            for line in unsafe.source.splitlines()) + '\n')
                result, payload, _env = self.native_scan(directory / label, target, skip=skip)
                self.assertEqual((result.returncode, payload['status'], payload['critical']),
                                 (int(bool(count)), 'ok', count), (payload, result.stderr))
        target.write_text('Net::HTTP.get(URI.parse(params[:prior]))\n' + URI_SHARED_BOUNDARIES[0][1])
        for attempt in range(2):
            result, payload, _env = self.native_scan(directory / ('partial-' + str(attempt)), target)
            self.assertEqual((result.returncode, payload['status'], payload['critical']),
                             (2, 'partial', 1), (payload, result.stderr))
            self.assertEqual(payload['extras']['profile']['cache_hits'], 0, payload)
            self.assertEqual([(row['rule'], row['line']) for row in payload['findings']
                              if row['severity'] == 'critical'], [(URL, 1)], payload)


class RubySemanticTests(LoggedCase):
    def check_case(self, case):
        target, records = self.observe(case)
        actual = sorted((record['rule'], record['line']) for record in records)
        expected = sorted((case.rule, line) for line in case.lines)
        self.assertEqual(actual, expected, (case.source, records))
        for record in records:
            self.assertEqual(record['severity'], 'critical', record)
            self.assertEqual(Path(record['path']).name, target.name, record)
            self.assertGreater(record['col'], 0, record)
            self.assertIn('params', record['message'], record)

    def test_numbered_parameter_boundaries_cannot_be_silently_clean(self):
        for contract, case in NUMBERED_BOUNDARIES:
            with self.subTest(case=case.name):
                if contract == 'incomplete':
                    with self.assertRaisesRegex(ValueError, 'incomplete'):
                        self.observe(case)
                else:
                    try:
                        self.check_case(case)
                    except ValueError as exc:
                        self.assertIn('incomplete', str(exc).lower())

    def test_ruby_binding_forms_preserve_sink_flow_or_report_incomplete(self):
        supported = (
            Case('parser_parallel_second', URL, '''
                unused, target = 'fixed', params[:url]
                Net::HTTP.get(URI.parse(target))''', (2,)),
            Case('parser_parallel_clean_second', URL, '''
                unused, target = params[:url], 'https://api.example.com/'
                Net::HTTP.get(URI.parse(target))''', ()),
            Case('parser_chained_assignment', URL, '''
                unused = target = params[:url]
                Net::HTTP.get(URI.parse(target))''', (2,)),
            Case('parser_default_argument', URL, '''
                def fetch(target, mode = 'get')
                  Net::HTTP.get(URI.parse(target))
                end
                fetch(params[:url])''', (2,)),
            Case('parser_keyword_order', URL, '''
                def fetch(other:, target:)
                  Net::HTTP.get(URI.parse(target))
                end
                fetch(target: params[:url], other: 'fixed')''', (2,)),
            Case('parser_keyword_clean_target', URL, '''
                def fetch(other:, target:)
                  Net::HTTP.get(URI.parse(target))
                end
                fetch(target: 'https://api.example.com/', other: params[:url])''', ()),
            Case('parser_brace_block_assignment', URL, '''
                target = 'https://api.example.com/'
                [1].each { |i| target = params[:url] }
                Net::HTTP.get(URI.parse(target))''', (3,)),
            Case('parser_singleton_class', URL, '''
                class Fetcher
                  class << self
                    def fetch(target)
                      Net::HTTP.get(URI.parse(target))
                    end
                  end
                end
                Fetcher.fetch(params[:url])''', (4,)),
            Case('parser_aliased_sink', URL, 'def fetch(target)\n  Net::HTTP.get(URI.parse(target))\nend\nalias dispatch fetch\ndispatch(params[:url])', (2,)),
        )
        for case in supported:
            with self.subTest(case=case.name):
                self.check_case(case)
        bounded = (
            Case('parser_rest_parameter', URL, 'def fetch(*targets)\n  Net::HTTP.get(URI.parse(targets[0]))\nend\nfetch(params[:url])', (2,)),
            Case('parser_lambda_sink', URL, 'fetch = ->(target) { Net::HTTP.get(URI.parse(target)) }\nfetch.call(params[:url])', (1,)),
            Case('parser_instance_sink', URL, 'class Fetcher\n def fetch(target)\n  Net::HTTP.get(URI.parse(target))\n end\nend\nFetcher.new.fetch(params[:url])', (3,)),
        )
        for case in bounded:
            with self.subTest(case=case.name):
                try:
                    self.check_case(case)
                except ValueError as exc:
                    self.assertIn('incomplete', str(exc).lower())

    def test_binding_preserving_alpha_rename_has_identical_security_result(self):
        safe = BY_NAME['url_safe_named_identity']
        renamed = BY_NAME['url_alpha_renamed_identity']
        self.assertEqual(safe.source.replace('safe_url', 'identity'), renamed.source)
        _, first = self.observe(safe)
        _, second = self.observe(renamed)
        for findings in (first, second):
            self.assertEqual([(row['rule'], row['line']) for row in findings], [(URL, 4)], findings)

    def test_malformed_selected_ruby_is_an_error(self):
        malformed = Case('malformed', URL, 'def fetch(params)\n  Net::HTTP.get(URI.parse(params[:url]))', ())
        with self.assertRaisesRegex(ValueError, 'incomplete|unclosed|unterminated|Ruby|ruby|parse'):
            self.observe(malformed)

    def test_local_summary_retains_structured_source_and_sink_evidence(self):
        _, findings = self.observe(BY_NAME['url_local_sink_summary'])
        self.assertEqual(len(findings), 1, findings)
        extras = findings[0].get('extras', {})
        trace = extras.get('taint_path', [])
        self.assertTrue(any(step.get('kind') == 'source' and step.get('line') == 4 for step in trace), findings)
        self.assertTrue(any(step.get('kind') == 'sink' and step.get('line') == 2 for step in trace), findings)
        self.assertEqual(extras.get('source_count'), 1, findings)

    def test_execution_boundary_keeps_independent_flow_and_invalidates_validation(self):
        case = Case('execution_keeps_other_flows', EVAL, f'''
            uri = URI.parse(params[:url])
            raise 'blocked' unless {URL_CHECK}
            File.read(params[:before])
            eval(params[:code])
            Net::HTTP.get(uri)
            File.read(params[:after])''', ())
        _, findings = self.observe(case)
        self.assertEqual(sorted((row['rule'], row['line']) for row in findings),
                         sorted(((PATH, 3), (EVAL, 4), (URL, 5), (PATH, 6))), findings)
        execution = next(row for row in findings if row['rule'] == EVAL)
        self.assertIs(execution['extras']['terminal_sink'], True, execution)
        self.assertIn('not interpreted', execution['extras']['analysis_boundary'])
        trace = execution['extras']['taint_path']
        self.assertEqual(trace[0]['kind'], 'source', execution)
        self.assertEqual((trace[-1]['kind'], trace[-1]['line']), ('sink', 4), execution)

    def test_unknown_selector_is_incomplete_and_keeps_proven_findings(self):
        for case in UNRESOLVED_DISPATCH_CASES:
            with self.subTest(case=case.name):
                directory = self.artifact / case.name
                directory.mkdir()
                target = directory / 'input.rb'
                target.write_text(case.source)
                records = []
                with self.assertRaisesRegex(ValueError, 'dispatch target is unresolved.*incomplete'):
                    for record in taint_ruby_traversal.run(RunContext(lang='ruby', files=[target])):
                        records.append(record)
                self.assertEqual([(row['rule'], row['line']) for row in records],
                                 [(case.rule, line) for line in case.lines], records)

    def test_sql_quoting_boundaries_preserve_independent_findings(self):
        for case in SQL_BOUNDARIES:
            with self.subTest(case=case.name):
                directory = self.artifact / case.name
                directory.mkdir()
                target = directory / 'input.rb'
                target.write_text(case.source)
                records = []
                with self.assertRaisesRegex(ValueError, 'SQL quoting or array-template context.*incomplete'):
                    records.extend(taint_ruby_traversal.run(RunContext(lang='ruby', files=[target])))
                self.assertEqual([(row['rule'], row['line']) for row in records],
                                 [(SQL, line) for line in case.lines], records)
                self.assertEqual(records[0]['extras']['query_argument'], 0)
                self.assertEqual(records[0]['extras']['taint_path'][-1]['kind'], 'sink')

    def test_helper_mutation_cannot_retain_a_callers_validation_proof(self):
        case = Case('url_helper_argument_mutation', URL, f'''
            def corrupt(uri, host)
              uri.host = host
            end
            uri = URI.parse(params[:url])
            raise 'blocked' unless {URL_CHECK}
            corrupt(uri, params[:host])
            Net::HTTP.get(uri)''', (7,))
        # Heap effects may be rejected as explicitly incomplete while this
        # frontend is scoped to local values; a successful clean answer is wrong.
        try:
            _, findings = self.observe(case)
        except ValueError as exc:
            self.assertIn('incomplete', str(exc).lower())
        else:
            self.assertEqual([(row['rule'], row['line']) for row in findings], [(URL, 7)], findings)

    def test_unresolved_selected_local_sink_forms_cannot_be_silently_clean(self):
        cases = (
            Case('url_default_argument_sink', URL, '''
                def dispatch(target, mode = :get)
                  Net::HTTP.get(URI.parse(target))
                end
                dispatch(params[:url])''', (2,)),
            Case('url_singleton_block_sink', URL, '''
                module Client
                  class << self
                    def dispatch(target)
                      Net::HTTP.get(URI.parse(target))
                    end
                  end
                end
                Client.dispatch(params[:url])''', (4,)),
            Case('url_lambda_sink', URL, '''
                dispatch = ->(target) { Net::HTTP.get(URI.parse(target)) }
                dispatch.call(params[:url])''', (1,)),
        )
        for case in cases:
            with self.subTest(case=case.name):
                try:
                    _, findings = self.observe(case)
                except ValueError as exc:
                    self.assertIn('incomplete', str(exc).lower())
                else:
                    self.assertEqual([(row['rule'], row['line']) for row in findings],
                                     [(URL, line) for line in case.lines], findings)


    def test_constant_receiver_rebinding_remains_explicitly_incomplete(self):
        for case in CONSTANT_RECEIVER_BOUNDARIES:
            with self.subTest(case=case.name):
                directory = self.artifact / case.name
                directory.mkdir()
                target = directory / 'input.rb'
                target.write_text(case.source)
                findings = []
                error = None
                started = time.monotonic()
                analyzer = taint_ruby_url if case.rule == URL else taint_ruby_traversal
                try:
                    for row in analyzer.run(RunContext(lang='ruby', files=[target])):
                        findings.append(row)
                except ValueError as exc:
                    error = str(exc)
                finally:
                    (directory / 'result.json').write_text(json.dumps({
                        'case': case.name, 'expected_rule': case.rule, 'expected_lines': case.lines,
                        'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                        'elapsed': time.monotonic() - started, 'error': error, 'findings': findings,
                    }, indent=2) + '\n')
                self.assertIsNotNone(error, findings)
                self.assertRegex(error, 'constant.*incomplete')
                self.assertEqual([(row['rule'], row['line']) for row in findings],
                                 [(case.rule, line) for line in case.lines], findings)

    def test_existing_literal_allowlist_fixtures_are_complete(self):
        for relative in ('ruby/open_redirect_clean/redirects.rb', 'ruby/ssrf_clean/request_urls.rb'):
            with self.subTest(fixture=relative):
                path = ROOT / 'test-suite' / relative
                self.check_case(Case('existing-' + path.parent.name, URL, path.read_text(), ()))

    def test_literal_constant_native_ruby_value_controls(self):
        executable = os.environ.get('UBS_RUBY_BIN') or shutil.which('ruby')
        if not executable:
            self.skipTest('native Ruby is required for literal constant value oracles')
        driver = '''require 'uri'
$observed = []
def params
  {file: '../private.txt', url: 'https://untrusted.example/leaf', before: 'before-marker'}
end
def flag
  false
end
def send_file(value)
  $observed << value.to_s
end
module Net
  module HTTP
    def self.get(value)
      $observed << value.to_s
    end
  end
end
begin
  load ARGV[0]
  eval(ARGV[1], TOPLEVEL_BINDING)
rescue => error
  raise unless error.message == 'blocked'
  $observed << 'blocked'
end
puts $observed
'''
        untrusted = 'https://untrusted.example/leaf'
        oracles = (
            ('url_literal_constant_allowlist_is_complete', 'Client.new.fetch', ['blocked']),
            ('url_nested_namespace_shadows_literal_allowlist', 'Outer::Client.new.fetch', [untrusted]),
            ('url_compact_scope_does_not_inherit_literal_allowlist', 'Outer::Client.new.fetch', [untrusted]),
            ('url_literal_allowlist_follows_nested_lexical_scope', 'Outer::Client.new.fetch', ['blocked']),
            ('url_literal_allowlist_root_qualification', 'App::Client.new.fetch', ['blocked']),
            ('url_literal_allowlist_qualified_value', 'Client.new.fetch', ['blocked']),
            ('url_rebound_literal_allowlist_remains_incomplete', '', ['before-marker', untrusted]),
            ('url_conditional_value_scope_cannot_prove_allowlist', 'Client.new.fetch', ['before-marker', untrusted]),
            ('url_literal_allowlist_singleton_override_remains_incomplete', '', ['before-marker', untrusted]),
            ('url_unknown_constant_value_remains_incomplete', '', ['before-marker', untrusted]),
            ('path_literal_file_receiver_cannot_borrow_basename', '', ['before-marker', '../private.txt']),
            ('url_qualified_constant_mutation_needs_shared_state', '', [untrusted]),
        )
        for name, invocation, expected in oracles:
            with self.subTest(case=name):
                case = next(case for case in (*LITERAL_CONSTANT_CASES, *CONSTANT_RECEIVER_BOUNDARIES)
                            if case.name == name)
                directory = self.artifact / ('native-' + name)
                directory.mkdir()
                target = directory / 'input.rb'
                target.write_text(case.source)
                command = [executable, '-e', driver, str(target), invocation]
                result = subprocess.run(command, capture_output=True, text=True, timeout=30)
                (directory / 'stdout.log').write_text(result.stdout)
                (directory / 'stderr.log').write_text(result.stderr)
                (directory / 'result.json').write_text(json.dumps({
                    'command': command, 'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                    'exit': result.returncode, 'expected': expected,
                }, indent=2) + '\n')
                self.assertEqual(result.returncode, 0, (command, result.stdout, result.stderr))
                self.assertEqual(result.stdout.splitlines(), expected, (command, result.stdout, result.stderr))

    def test_constant_receiver_native_ruby_value_controls(self):
        executable = os.environ.get('UBS_RUBY_BIN') or shutil.which('ruby')
        if not executable:
            self.skipTest('native Ruby is required for constant receiver value oracles')
        # Ruby performs the binding and URI/File transformations. These two
        # application boundary methods only retain their actual arguments;
        # the oracle does not issue network requests or read arbitrary paths.
        driver = '''require 'uri'
$observed = []
def params
  {file: '../private.txt', url: 'https://untrusted.example/leaf'}
end
def send_file(value)
  $observed << value.to_s
end
module Net
  module HTTP
    def self.get(value)
      $observed << value.to_s
    end
  end
end
load ARGV[0]
eval(ARGV[1], TOPLEVEL_BINDING)
puts $observed
'''
        oracles = (
            ('path_nested_file_identity_is_not_basename', 'App.download', '../private.txt'),
            ('path_nested_file_visible_basename_body', 'App.download', 'private.txt'),
            ('path_root_qualification_bypasses_nested_file', 'App.download', 'private.txt'),
            ('url_nested_constant_helper_returns_literal', 'App.fetch', 'https://api.example.com/health'),
            ('url_nested_constant_helper_returns_input', 'App.fetch', 'https://untrusted.example/leaf'),
            ('url_nested_constant_helper_contains_sink', 'App.fetch', 'https://untrusted.example/leaf'),
            ('url_nested_lexical_module_selects_inner_helper', 'App::Worker.fetch', 'https://api.example.com/health'),
            ('url_compact_module_does_not_inherit_outer_lexical_scope', 'App::Worker.fetch', 'https://untrusted.example/leaf'),
            ('url_root_helper_bypasses_nested_safe_namesake', 'App.fetch', 'https://untrusted.example/leaf'),
            ('url_constant_alias_keeps_selected_literal_helper', 'App.fetch', 'https://api.example.com/health'),
            ('url_constant_alias_keeps_selected_sink_helper', 'App.fetch', 'https://untrusted.example/leaf'),
            ('path_nested_file_alias_does_not_borrow_builtin_proof', 'App.download', '../private.txt'),
            ('path_method_definition_through_file_alias', '', '../private.txt'),
            ('path_literal_method_definition_through_file_alias', '', 'safe.txt'),
            ('path_rebound_separator_is_not_containment', '', '/srv/private.txt'),
            ('url_conditional_namespace_cannot_prove_safe_helper', 'App.fetch', 'https://untrusted.example/leaf'),
            ('url_constant_alias_captures_before_rebinding', '', 'https://untrusted.example/leaf'),
            ('url_qualified_namespace_reopen_needs_owner_binding', '', 'https://untrusted.example/leaf'),
            ('url_conditional_method_alias_cannot_hide_inherited_body', 'App.fetch', 'https://untrusted.example/leaf'),
            ('url_conditional_alias_chain_cannot_prove_helper', 'App.fetch', 'https://untrusted.example/leaf'),
            ('path_colon_method_definition_through_file_alias', '', '../private.txt'),
            ('path_literal_colon_definition_through_file_alias', '', 'safe.txt'),
            ('url_constant_alias_before_lexical_shadow', 'App.fetch', 'https://untrusted.example/leaf'),
            ('url_constant_alias_after_lexical_shadow', 'App.fetch', 'https://api.example.com/health'),
            ('path_ancestor_file_is_not_builtin_sanitizer', 'Child.download', '../private.txt'),
            ('path_root_file_bypasses_ancestor', 'Child.download', 'private.txt'),
            ('path_lexical_file_precedes_safe_ancestor', 'App::Child.download', '../private.txt'),
            ('path_safe_lexical_file_precedes_ancestor', 'App::Child.download', 'private.txt'),
        )
        for name, invocation, expected in oracles:
            with self.subTest(case=name):
                case = next(case for case in (*CONSTANT_RECEIVER_CASES, *CONSTANT_RECEIVER_BOUNDARIES)
                            if case.name == name)
                directory = self.artifact / ('native-' + name)
                directory.mkdir()
                target = directory / 'input.rb'
                target.write_text(case.source)
                command = [executable, '-e', driver, str(target), invocation]
                started = time.monotonic()
                result = subprocess.run(command, capture_output=True, text=True, timeout=30)
                (directory / 'stdout.log').write_text(result.stdout)
                (directory / 'stderr.log').write_text(result.stderr)
                (directory / 'result.json').write_text(json.dumps({
                    'command': command, 'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                    'elapsed': time.monotonic() - started, 'exit': result.returncode,
                    'expected': expected,
                }, indent=2) + '\n')
                self.assertEqual(result.returncode, 0, (command, result.stdout, result.stderr))
                self.assertEqual(result.stdout.splitlines(), [expected], (command, result.stdout, result.stderr))


    def test_argument_mutation_survives_appending_receiver_call(self):
        self.check_case(ARGUMENT_MUTATION_BY_NAME['argument_mutation_append_aliases'])

    def test_argument_mutation_array_append_preserves_element(self):
        self.check_case(ARGUMENT_MUTATION_BY_NAME['argument_mutation_array_append'])

    def test_argument_mutation_returns_live_receiver_alias(self):
        self.check_case(ARGUMENT_MUTATION_BY_NAME['argument_mutation_returned_alias'])

    def test_argument_mutation_final_replacement_still_cleans(self):
        self.check_case(ARGUMENT_MUTATION_BY_NAME['argument_mutation_replacement_control'])

    def test_argument_mutation_does_not_import_rootless_exception_alternative(self):
        self.check_case(ARGUMENT_MUTATION_BY_NAME['argument_mutation_rootless_exception_alternative'])

    def test_argument_mutation_shovel_rhs_preserves_receiver_write(self):
        self.check_case(ARGUMENT_MUTATION_BY_NAME['argument_mutation_shovel_rhs'])

    def test_argument_mutation_index_uses_receiver_after_index_evaluation(self):
        self.check_case(ARGUMENT_MUTATION_BY_NAME['argument_mutation_index_receiver'])

    @unittest.expectedFailure
    def test_argument_mutation_argument_replacement_cleans_before_append(self):
        # The source and zero-finding expectation stay intact: helper mutation
        # summaries still retain old provenance after this proven clean write.
        self.check_case(ARGUMENT_MUTATION_CLEAN_HELPER_FOLLOWUP)

    def test_argument_mutation_direct_replacement_cleans_before_append(self):
        self.check_case(ARGUMENT_MUTATION_BY_NAME['argument_mutation_direct_argument_cleans_receiver'])

    def test_argument_mutation_transient_join_does_not_change_process_operand(self):
        self.check_case(Case('argument_mutation_transient_process_receiver', SHELL_COMMAND, '''
            def choose(flag, left, right)
              if flag
                left
              else
                right
              end
            end
            command = 'echo'
            choose(flag, command, params[:path]).concat(system(command).to_s)''', ()))

    def test_argument_mutation_does_not_import_other_joined_objects(self):
        self.check_case(Case('argument_mutation_unrelated_join', PATH, '''
            clean = 'fixed.txt'
            other = params[:path]
            if params[:choose]
              maybe = clean
            else
              maybe = other
            end
            clean.concat('')
            File.read(clean)''', ()))

    def test_argument_mutation_does_not_import_contained_siblings(self):
        self.check_case(Case('argument_mutation_contained_sibling', PATH, '''
            clean = 'fixed.txt'
            other = params[:path]
            values = [clean, other]
            clean.concat('')
            File.read(clean)''', ()))

    def test_argument_mutation_native_ruby_value_witnesses(self):
        executable = os.environ.get('UBS_RUBY_BIN') or shutil.which('ruby')
        if not executable:
            self.skipTest('native Ruby is required for captured-reference mutation witnesses')
        driver = r'''require 'json'
require 'uri'
$observed = []
def params
  {path: '../outside.txt', url: 'https://evil.example/', choose: ARGV[1] == 'true'}
end
class File
  def self.read(value, *_arguments); $observed << value.dup; end
end
module Net
  module HTTP
    def self.get(value); $observed << value.to_s; end
  end
end
eval(File.binread(ARGV[0]), TOPLEVEL_BINDING, ARGV[0])
STDOUT.write(JSON.generate($observed))
'''
        expected_values = {
            'argument_mutation_append_aliases': ['../outside.txt', '../outside.txt'],
            'argument_mutation_array_append': ['../outside.txt'],
            'argument_mutation_returned_alias': ['https://evil.example/'],
            'argument_mutation_replacement_control': ['fixed.txt', 'fixed.txt'],
            'argument_mutation_rootless_exception_alternative': ['fixedx'],
            'argument_mutation_shovel_rhs': ['../outside.txt'],
            'argument_mutation_index_receiver': ['../outside.txt'],
            'argument_mutation_direct_argument_cleans_receiver': ['fixed.txtfixed.txt'],
            'argument_mutation_argument_cleans_receiver': ['fixed.txt'],
            'captured_argument_native_path': ['../outside.txt'],
            'captured_argument_helper_path': ['../outside.txt'],
            'captured_argument_clean_overwrite': ['fixed.txt'],
            'captured_argument_keyword_path': ['../outside.txt'],
            'captured_argument_keyword_clean_overwrite': ['fixed.txt'],
            'captured_argument_alias': ['../outside.txt'],
            'captured_argument_literal_splat': ['../outside.txt'],
            'captured_argument_after_literal_splat': ['../outside.txt'],
            'captured_argument_keyword_after_splat': ['../outside.txt'],
            'captured_argument_index_method': ['../outside.txt'],
            'captured_argument_contained_value': ['../outside.txt'],
            'captured_argument_hash_storage': ['../outside.txt'],
            'captured_argument_returned_reference': ['https://evil.example/'],
            'captured_argument_rebound_parameter': ['fixed.txt'],
            'captured_argument_independent_copy': ['fixed.txt'],
            'captured_argument_contained_sibling_control': ['fixed.txt'],
        }
        for case in (*ARGUMENT_MUTATION_CASES, *CAPTURED_ARGUMENT_CASES,
                     ARGUMENT_MUTATION_CLEAN_HELPER_FOLLOWUP):
            choices = (False, True) if case.name == 'argument_mutation_rootless_exception_alternative' else (False,)
            for choice in choices:
                with self.subTest(case=case.name, choose=choice):
                    directory = self.artifact / ('native-' + case.name + '-' + str(choice))
                    directory.mkdir()
                    target = directory / 'source.rb'
                    target.write_text(case.source)
                    command = [executable, '--disable-gems', '-e', driver, str(target), str(choice).lower()]
                    result = subprocess.run(command, cwd=directory, text=True, capture_output=True,
                                            timeout=30, preexec_fn=prevent_child_deletion)
                    expected = expected_values[case.name]
                    (directory / 'stdout.log').write_text(result.stdout)
                    (directory / 'stderr.log').write_text(result.stderr)
                    (directory / 'identity.json').write_text(json.dumps({
                        'command': command, 'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                        'exit': result.returncode, 'expected': expected,
                    }, indent=2) + '\n')
                    self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
                    self.assertEqual(json.loads(result.stdout), expected, (case.name, result.stdout, result.stderr))


class RubyHashStoreTests(LoggedCase):
    check_case = RubySemanticTests.check_case
    native_scan = RubyRequestSourceTests.native_scan

    def test_hash_fallback_boundaries_preserve_prior_findings(self):
        bodies = {
            'unknown-key': "slots = {}\nvalue = slots.fetch(params[:key]) { params[:path] }\n",
            'unknown-receiver': "slots = params[:slots]\nvalue = slots.fetch(:target) { params[:path] }\n",
            'overridden-fetch': "class Hash\n  def fetch(key)\n    'changed'\n  end\nend\nslots = {}\nvalue = slots.fetch(:target) { params[:path] }\n",
            'frozen-delete': "slots = {}.freeze\nvalue = slots.delete(:target) { params[:path] }\n",
            'mutated-key': "def change(key)\n  key.replace(params[:key])\nend\nslots = {}\nkey = 'target'\nvalue = slots.fetch(key, change(key)) { params[:path] }\n",
            'mixed-receiver': "slots = {}\nif params[:choose]\n  slots = 'other'\nend\nvalue = slots.fetch(:target) { params[:path] }\n",
        }
        for name, body in bodies.items():
            with self.subTest(case=name):
                target = self.artifact / ('hash-fallback-' + name + '.rb')
                target.write_text('File.read(params[:before])\n' + body, encoding='utf-8')
                rows = []
                with self.assertRaisesRegex(ValueError, 'incomplete'):
                    rows.extend(taint_ruby_traversal.flow_findings(target, 'path'))
                self.assertIn((PATH, 1), [(row[0], row[1]) for row in rows])

    def test_hash_fallback_ruby_value_witnesses(self):
        executable = os.environ.get('UBS_RUBY_BIN') or shutil.which('ruby')
        if not executable:
            self.skipTest('Ruby is required for Hash fallback value witnesses')
        driver = '''require 'json'
require 'uri'
$observed = []
def params
  {path: '../outside.txt', target: '../target.txt', url: 'https://evil.example/',
   query: 'SELECT untrusted', code: 'untrusted-code'}
end
class File
  def self.read(value); $observed << value&.dup; end
end
module Net
  module HTTP
    def self.get(value); $observed << value.to_s; end
  end
end
module ActiveRecord
  class Base
    def self.connection; self; end
    def self.execute(value); $observed << value.dup; end
  end
end
def eval(value); $observed << value.dup; end
load ARGV[0]
puts JSON.generate($observed)
'''
        expected = {
            'hash_fetch_missing_block_result': ['../outside.txt'],
            'hash_delete_missing_block_result': ['../outside.txt'],
            'hash_fetch_present_skips_block': ['fixed.txt', 'unchanged.txt'],
            'hash_fetch_present_nil_skips_block': ['fixed.txt'],
            'hash_fetch_default_is_eager_but_block_wins': ['fixed.txt'],
            'hash_fetch_key_parameter_and_scope': [None, '../target.txt', '../outside.txt'],
            'hash_fetch_returned_reference': ['../outside.txt'],
            'hash_fetch_missing_block_updates_alias': ['../outside.txt'],
            'hash_delete_returns_removed_reference': ['../outside.txt', None],
            'hash_delete_missing_block_updates_alias': ['../outside.txt'],
            'hash_fetch_selected_helper_return': ['../outside.txt'],
            'hash_fetch_present_helper_skips_block': ['fixed.txt'],
            'hash_fetch_eager_key_populates_receiver': ['../outside.txt'],
            'hash_fetch_eager_default_changes_receiver': ['../outside.txt'],
            'hash_fetch_next_result': ['../outside.txt'],
            'hash_delete_break_result': ['../outside.txt'],
            'hash_fetch_exception_preserves_effects': ['../outside.txt'],
            'hash_fetch_fallback_url': ['https://evil.example/'],
            'hash_fetch_fallback_sql': ['SELECT untrusted'],
            'hash_delete_fallback_eval': ['untrusted-code'],
        }
        for case in HASH_FALLBACK_CASES:
            with self.subTest(case=case.name):
                target = self.artifact / ('witness-' + case.name + '.rb')
                target.write_text(case.source, encoding='utf-8')
                result = subprocess.run([executable, '-e', driver, str(target)],
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), expected[case.name], result.stderr)

    def test_hash_store_boundaries_preserve_prior_findings(self):
        for name, body in HASH_STORE_BOUNDARIES:
            with self.subTest(case=name):
                directory = self.artifact / name
                directory.mkdir()
                target = directory / 'source.rb'
                source = 'File.read(params[:prior])\n' + textwrap.dedent(body).strip('\n') + '\n'
                target.write_text(source)
                rows = []
                with self.assertRaisesRegex(ValueError, 'incomplete'):
                    for row in taint_ruby_traversal.flow_findings(target, 'path'):
                        rows.append(row)
                (directory / 'findings.json').write_text(json.dumps(rows, indent=2) + '\n')
                self.assertIn((PATH, 1), [(row[0], row[1]) for row in rows], (source, rows))
                if name == 'hash_store_unknown_key':
                    # A key protocol is unresolved, but a fixed RHS is not a
                    # tainted value merely because that key came from input.
                    self.assertEqual([(row[0], row[1]) for row in rows], [(PATH, 1)], (source, rows))

    def test_hash_store_native_ruby_value_witnesses(self):
        executable = shutil.which('ruby')
        if not executable:
            self.skipTest('native Ruby is required for Hash#store value witnesses')
        driver = r'''require 'json'
require 'uri'
$observed = []
$input = JSON.parse(ARGV[1], symbolize_names: true)
def params; $input; end
def obtain_slots; {}; end
class File
  def self.read(value); $observed << value.dup; end
end
module Net
  module HTTP
    def self.get(value); $observed << value.to_s; end
  end
end
module ActiveRecord
  class Base
    def self.connection; self; end
    def self.execute(value); $observed << value.dup; end
  end
end
load ARGV[0]
STDOUT.write(JSON.generate($observed))
'''
        programs = [(case.name, case.source, HASH_STORE_RUNTIME_VALUES[case.name], True)
                    for case in HASH_STORE_CASES]
        programs.extend((case.name, case.source, INDEXED_ASSIGNMENT_RUNTIME_VALUES[case.name], True)
                        for case in INDEXED_ASSIGNMENT_CASES)
        programs.extend((name + '_false', HASH_STORE_BY_NAME[name].source, values, False)
                        for name, values in (
                            ('hash_store_branch_write', ['fixed.txt']),
                            ('hash_store_branch_clean_overwrites', ['right.txt'])))
        boundary_values = {
            'hash_compose_conflict_callback': ['../before.txt', '../outside.txt'],
            'hash_compose_operand_coercion': ['../before.txt', '../outside.txt'],
            'hash_compose_mixed_coercion': ['../before.txt', '../outside.txt'],
            'hash_compose_mixed_nil': ['../before.txt', '../outside.txt'],
            'hash_compose_frozen_write': ['../before.txt', 'old.txt'],
            'hash_compose_override': ['../before.txt', '../outside.txt'],
            'hash_store_unknown_key': ['../before.txt', 'fixed.txt'],
            'hash_store_unknown_receiver': ['../before.txt', 'fixed.txt'],
            'hash_store_custom_key_protocol': ['../before.txt'],
            'hash_store_instance_override': ['../before.txt', '../outside.txt'],
            'hash_store_singleton_override': ['../before.txt', '../outside.txt'],
            'hash_store_refined_dispatch': ['../before.txt', '../outside.txt'],
            'hash_store_nested_hash': ['../before.txt', '../outside.txt'],
            'hash_store_key_mutated_during_rhs': ['../before.txt', 'fixed.txt', '../outside.txt'],
            'hash_literal_string_key_override': ['../before.txt', 'fixed.txt'],
            'hash_literal_symbol_key_override': ['../before.txt', 'fixed.txt'],
        }
        programs.extend((name, 'File.read(params[:prior])\n' + textwrap.dedent(body).strip('\n') + '\n',
                         boundary_values[name], True) for name, body in HASH_STORE_BOUNDARIES)
        for name, source, expected, choose in programs:
            with self.subTest(case=name):
                directory = self.artifact / ('native-' + name)
                directory.mkdir()
                target = directory / 'source.rb'
                target.write_text(source)
                inputs = {'path': '../outside.txt', 'other': '../other.txt', 'prior': '../before.txt',
                          'url': 'https://outside.example/private', 'sql': 'SELECT untrusted',
                          'key': 'target', 'choose': choose}
                command = [executable, '--disable-gems', '-e', driver, str(target), json.dumps(inputs)]
                result = subprocess.run(command, cwd=directory, text=True, capture_output=True,
                                        timeout=30, preexec_fn=prevent_child_deletion)
                (directory / 'stdout.log').write_text(result.stdout)
                (directory / 'stderr.log').write_text(result.stderr)
                (directory / 'identity.json').write_text(json.dumps({
                    'command': command, 'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                    'exit': result.returncode, 'expected': expected,
                }, indent=2) + '\n')
                self.assertEqual(result.returncode, 0, (source, result.stdout, result.stderr))
                self.assertEqual(json.loads(result.stdout), expected, (name, result.stdout, result.stderr))

    def test_hash_store_cache_edit_and_policy_controls(self):
        directory = self.artifact / 'hash-store-cache-policy'
        directory.mkdir()
        target = directory / 'selected.rb'
        unsafe = HASH_STORE_BY_NAME['hash_store_ignored_write'].source
        clean = HASH_STORE_BY_NAME['hash_store_clean_overwrite'].source
        for attempt, (source, lines, hits) in enumerate(((unsafe, (3,), 0), (unsafe, (3,), 1),
                                                       (clean, (), 0), (clean, (), 1))):
            target.write_text(source)
            result, payload, _env = self.native_scan(directory / str(attempt), target)
            self.assertEqual((result.returncode, payload['status'], payload['files'], payload['critical']),
                             (int(bool(lines)), 'ok', 1, len(lines)), (payload, result.stderr))
            self.assertEqual([(row['rule'], row['line'], row['col']) for row in payload['findings']
                              if row['severity'] == 'critical'], [(PATH, line, 1) for line in lines], payload)
            self.assertEqual(payload['extras']['profile']['cache_hits'], hits, payload)
        for label, source, skip, count in (
                ('sink-suppressed', unsafe.rstrip() + ' # ubs:ignore[ruby.taint.path_traversal]\n', '', 0),
                ('unrelated-suppression', unsafe.rstrip() + ' # ubs:ignore[ruby.taint.outbound_url]\n', '', 1),
                ('security-disabled', unsafe, '6', 0)):
            with self.subTest(case=label):
                target.write_text(source)
                result, payload, _env = self.native_scan(directory / label, target, skip=skip)
                self.assertEqual((result.returncode, payload['status'], payload['critical']),
                                 (int(bool(count)), 'ok', count), (payload, result.stderr))


def semantic_test(case):
    def test(self):
        self.check_case(case)
    return test


for _case in CASES + CAPTURED_ARGUMENT_CASES:
    setattr(RubySemanticTests, 'test_' + _case.name, semantic_test(_case))

for _case in HASH_STORE_CASES + INDEXED_ASSIGNMENT_CASES + HASH_FALLBACK_CASES:
    setattr(RubyHashStoreTests, 'test_' + _case.name, semantic_test(_case))


@unittest.skipUnless(os.environ.get('UBS_RUBY_TAINT_E2E') == '1', 'set UBS_RUBY_TAINT_E2E=1 for actual CLI scans')
class RubyPublicTests(LoggedCase):
    def scan(self, directory, target, fmt='json', extra=(), module=False):
        directory.mkdir(parents=True, exist_ok=True)
        executable = ['bash', str(ROOT / 'modules/ubs-ruby.sh'), '--no-bundler'] if module else [str(ROOT / 'ubs'), '--only=ruby']
        command = [*executable, '--ci', '--format=' + fmt, *extra, str(target)]
        env = {**os.environ, 'UBS_NO_AUTO_UPDATE': '1', 'UBS_ENABLE_AUTO_UPDATE': '0',
               'CI': '1', 'NO_COLOR': '1', 'UBS_CACHE_DIR': str(self.artifact / 'cache'),
               'XDG_DATA_HOME': str(self.artifact / 'data'),
               'XDG_CONFIG_HOME': str(self.artifact / 'config'),
               'PYTHONDONTWRITEBYTECODE': '1'}
        started = time.monotonic()
        # Artifact directories vary per attempt; the actual project/cwd must
        # stay fixed to exercise a real cache replay in the same scan context.
        execution_cwd = target.parent if target.is_file() else target
        result = subprocess.run(command, cwd=execution_cwd, env=env, text=True, capture_output=True, timeout=180)
        (directory / 'stdout.log').write_text(result.stdout)
        (directory / 'stderr.log').write_text(result.stderr)
        (directory / 'identity.json').write_text(json.dumps({
            'command': command, 'cwd': str(execution_cwd), 'elapsed': time.monotonic() - started,
            'exit': result.returncode, 'format': fmt,
            'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest() if target.is_file() else None,
            'path': env.get('PATH'),
        }, indent=2) + '\n')
        try:
            payload = json.loads(result.stdout)
        except ValueError:
            self.fail((command, result.returncode, result.stdout, result.stderr))
        return result, payload

    def assert_findings(self, result, payload, case, fmt, selected):
        self.assertEqual(result.returncode, int(bool(case.lines)), (result.stdout, result.stderr))
        if fmt == 'json':
            self.assertEqual(payload['status'], 'ok', payload)
            self.assertEqual(payload['failed_modules'], [], payload)
            self.assertEqual(payload['totals']['files'], 1, payload)
            self.assertEqual(payload['totals']['critical'], len(case.lines), payload)
            records = payload['findings']
            target = [(r['rule_id'], r['line']) for r in records if r['rule_id'] in TARGET_RULES]
            paths = [r['file'] for r in records if r['rule_id'] in TARGET_RULES]
        else:
            records = [r for run in payload['runs'] for r in run.get('results', [])]
            target = [(r['ruleId'], r['locations'][0]['physicalLocation']['region']['startLine'])
                      for r in records if r['ruleId'] in TARGET_RULES]
            paths = [r['locations'][0]['physicalLocation']['artifactLocation']['uri']
                     for r in records if r['ruleId'] in TARGET_RULES]
        self.assertEqual(sorted(target), [(case.rule, line) for line in case.lines], (payload, result.stderr))
        for path in paths:
            from urllib.parse import unquote
            self.assertEqual(Path(unquote(path)).name, selected.name, payload)

    def test_hash_store_reaches_public_json_and_sarif(self):
        names = ('hash_store_ignored_write', 'hash_store_rhs_identity',
                 'hash_store_clean_overwrite', 'hash_store_helper_updates_receiver',
                 'hash_store_path_sanitizer_is_not_url_proof')
        cases = [HASH_STORE_BY_NAME[name] for name in names]
        cases.extend(INDEXED_ASSIGNMENT_BY_NAME[name] for name in (
            'indexed_assignment_key_injects_rhs', 'indexed_assignment_key_cleans_rhs',
            'indexed_assignment_key_precedes_rhs_helper_sink',
            'indexed_assignment_key_raises_before_rhs'))
        boundary_name, boundary_body = next(case for case in HASH_STORE_BOUNDARIES
                                            if case[0] == 'hash_store_unknown_key')
        cases.append(Case(boundary_name, PATH, 'File.read(params[:prior])\n'
                          + textwrap.dedent(boundary_body).strip('\n') + '\n', (1,)))
        for case in cases:
            partial = case.name == boundary_name
            directory = self.artifact / case.name
            directory.mkdir()
            selected = directory / 'selected.rb'
            selected.write_text(case.source)
            (directory / 'unselected.rb').write_text('File.read(params[:unselected])\n')
            source_lines = case.source.splitlines()
            expected = [(case.rule, line,
                         len(source_lines[line - 1]) - len(source_lines[line - 1].lstrip()) + 1,
                         'critical') for line in case.lines]
            for module in (False, True):
                for fmt in ('json', 'sarif'):
                    with self.subTest(case=case.name, module=module, format=fmt):
                        result, payload = self.scan(directory / f'{module}-{fmt}', selected,
                                                    fmt, module=module)
                        self.assertEqual(result.returncode, 2 if partial else int(bool(case.lines)),
                                         (result.stdout, result.stderr))
                        if fmt == 'json':
                            self.assertEqual(payload['status'], 'partial' if partial else 'ok', payload)
                            counts = payload if module else payload['totals']
                            self.assertEqual(tuple(counts[key] for key in ('files', 'critical', 'warning', 'info')),
                                             (1, len(case.lines), 0, 0), payload)
                            rows = payload.get('findings', [])
                            actual = [(row['rule' if module else 'rule_id'], row['line'],
                                       row['col'], row['severity']) for row in rows]
                            for row in rows:
                                self.assertEqual(Path(row.get('path', row.get('file'))).name,
                                                 selected.name, row)
                            if module and partial:
                                self.assertEqual(payload['module_error'], 'ANALYZER_ERROR', payload)
                            if not module:
                                self.assertEqual(bool(payload['failed_modules']), partial, payload)
                        else:
                            self.assertEqual(payload['version'], '2.1.0', payload)
                            self.assertTrue(payload['runs'], payload)
                            rows = [row for run in payload['runs'] for row in run.get('results', [])]
                            actual = []
                            for row in rows:
                                physical = row['locations'][0]['physicalLocation']
                                actual.append((row['ruleId'], physical['region']['startLine'],
                                               physical['region']['startColumn'],
                                               {'error': 'critical', 'warning': 'warning',
                                                'note': 'info'}[row['level']]))
                                self.assertEqual(Path(physical['artifactLocation']['uri']).name,
                                                 selected.name, row)
                            invocations = [item for run in payload['runs'] for item in run.get('invocations', [])]
                            if partial:
                                self.assertTrue(any(not item['executionSuccessful'] and item.get('exitCode') == 2
                                                    for item in invocations), payload)
                            else:
                                self.assertTrue(all(item['executionSuccessful'] for item in invocations), payload)
                        self.assertEqual(sorted(actual), sorted(expected), payload)
                        if partial:
                            self.assertIn('incomplete', json.dumps(payload).lower(), payload)
                        print('RUBY_HASH_STORE_PUBLIC_PASS', case.name,
                              'module' if module else 'runner', fmt, flush=True)

    def test_stdin_reaches_public_json_and_sarif(self):
        cases = (
            Case('stdin_public_buffer', PATH,
                 'buffer = "fixed.txt"\nSTDIN.read(nil, buffer)\nFile.read(buffer)', (3,)),
            Case('stdin_public_zero', PATH, 'File.read(STDIN.read(0))', ()),
            Case('stdin_public_redirect', 'ruby.redirect.open', 'redirect_to STDIN.gets', (1,)),
            Case('stdin_public_header', 'ruby.header-injection.response',
                 'response.set_header("X-Value", $stdin.read)', (1,)),
            Case('stdin_public_while', PATH,
                 'while (line = STDIN.gets)\n  File.read(line)\nend', (2,)),
            Case('stdin_public_lastline', PATH, 'STDIN.readline\nFile.read($_)', (2,)),
            Case('stdin_public_partial', PATH,
                 'File.read(STDIN.read)\nSTDIN.reopen("fixed.txt")', (1,)),
        )
        for case in cases:
            partial = case.name.endswith('_partial')
            directory = self.artifact / case.name
            directory.mkdir()
            target = directory / 'selected source.rb'
            target.write_text(case.source)
            (directory / 'unselected.rb').write_text('eval(STDIN.read)\n')
            for module in (False, True):
                for fmt in ('json', 'sarif'):
                    with self.subTest(case=case.name, module=module, format=fmt):
                        result, payload = self.scan(directory / f'{module}-{fmt}', target, fmt, module=module)
                        self.assertEqual(result.returncode, 2 if partial else int(bool(case.lines)),
                                         (result.stdout, result.stderr))
                        if fmt == 'json':
                            counts = payload if module else payload['totals']
                            self.assertEqual((payload['status'], counts['files'], counts['critical']),
                                             ('partial' if partial else 'ok', 1, len(case.lines)), payload)
                            rows = [row for row in payload['findings'] if row['severity'] == 'critical']
                            actual = [(row['rule' if module else 'rule_id'], row['line']) for row in rows]
                            paths = [row.get('path', row.get('file')) for row in rows]
                            if not module:
                                self.assertEqual(bool(payload['failed_modules']), partial, payload)
                        else:
                            rows = [row for run in payload['runs'] for row in run.get('results', [])
                                    if row['level'] == 'error']
                            actual = [(row['ruleId'], row['locations'][0]['physicalLocation']['region']['startLine'])
                                      for row in rows]
                            paths = [row['locations'][0]['physicalLocation']['artifactLocation']['uri'] for row in rows]
                            invocations = [item for run in payload['runs'] for item in run.get('invocations', [])]
                            self.assertEqual(any(not item['executionSuccessful'] for item in invocations), partial, payload)
                        self.assertEqual(sorted(actual), [(case.rule, line) for line in case.lines], payload)
                        from urllib.parse import unquote
                        self.assertTrue(all(Path(unquote(path)).name == target.name for path in paths), payload)
                        print('RUBY_STDIN_PUBLIC_PASS', case.name, 'module' if module else 'runner', fmt, flush=True)

    def test_argument_mutation_reaches_public_json_and_sarif(self):
        captured = tuple(CAPTURED_ARGUMENT_BY_NAME[name] for name in (
            'captured_argument_native_path', 'captured_argument_helper_path',
            'captured_argument_clean_overwrite', 'captured_argument_keyword_path',
            'captured_argument_keyword_clean_overwrite', 'captured_argument_returned_reference'))
        for case in ARGUMENT_MUTATION_CASES + captured:
            directory = self.artifact / case.name
            directory.mkdir()
            selected = directory / 'selected.rb'
            selected.write_text(case.source)
            (directory / 'unselected.rb').write_text('File.read(params[:unselected])\n')
            expected = [(case.rule, line, 1, 'critical') for line in case.lines]
            for module in (False, True):
                for fmt in ('json', 'sarif'):
                    with self.subTest(case=case.name, module=module, format=fmt):
                        result, payload = self.scan(directory / f'{module}-{fmt}', selected, fmt, module=module)
                        self.assertEqual(result.returncode, int(bool(case.lines)),
                                         (result.stdout, result.stderr))
                        if fmt == 'json':
                            self.assertEqual(payload['status'], 'ok', payload)
                            counts = payload if module else payload['totals']
                            self.assertEqual(tuple(counts[key] for key in ('files', 'critical', 'warning', 'info')),
                                             (1, len(case.lines), 0, 0), payload)
                            rows = payload['findings']
                            actual = [(row['rule' if module else 'rule_id'], row['line'], row['col'], row['severity'])
                                      for row in rows]
                            for row in rows:
                                self.assertEqual(Path(row.get('path', row.get('file'))).name, selected.name, row)
                            if not module:
                                self.assertEqual(payload['failed_modules'], [], payload)
                        else:
                            self.assertEqual(payload['version'], '2.1.0', payload)
                            rows = [row for run in payload['runs'] for row in run.get('results', [])]
                            actual = []
                            for row in rows:
                                physical = row['locations'][0]['physicalLocation']
                                actual.append((row['ruleId'], physical['region']['startLine'],
                                               physical['region']['startColumn'],
                                               {'error': 'critical', 'warning': 'warning', 'note': 'info'}[row['level']]))
                                self.assertEqual(Path(physical['artifactLocation']['uri']).name, selected.name, row)
                            # UBS emits invocation metadata for incomplete/error
                            # runs; healthy SARIF runs may omit that optional field.
                            self.assertTrue(payload['runs'], payload)
                            invocations = [item for run in payload['runs'] for item in run.get('invocations', [])]
                            for item in invocations:
                                self.assertIs(item['executionSuccessful'], True, payload)
                                if 'exitCode' in item:
                                    self.assertIn(item['exitCode'], (0, 1), payload)
                                self.assertFalse(any(note.get('level') == 'error' for note in
                                                     item.get('toolExecutionNotifications', [])), payload)
                        self.assertEqual(sorted(actual), sorted(expected), payload)
                        print('RUBY_ARGUMENT_MUTATION_PUBLIC_PASS', case.name,
                              'module' if module else 'runner', fmt, flush=True)

    def test_process_flow_reaches_public_json_and_sarif(self):
        names = {'process_system', 'process_helper_sink', 'process_fixed_argv',
                 'process_executable_alias', 'process_shell_flag_alias',
                 'process_shell_positional_data', 'process_array_argv',
                 'process_local_method_control'}
        for case in PROCESS_CASES:
            if case.name not in names:
                continue
            directory = self.artifact / case.name
            directory.mkdir()
            selected = directory / 'selected source.rb'
            selected.write_text(case.source)
            (directory / 'unselected.rb').write_text('system(params[:unselected])\n')
            for fmt in ('json', 'sarif'):
                with self.subTest(case=case.name, format=fmt):
                    result, payload = self.scan(directory / fmt, selected, fmt)
                    self.assert_findings(result, payload, case, fmt, selected)

    def test_selected_file_json_and_sarif_semantic_controls(self):
        names = ('url_direct', 'url_safe_named_identity', 'url_alpha_renamed_identity',
                 'url_literal_overwrite', 'url_local_sink_summary', 'url_guard_exact_uri',
                 'url_guard_on_unrelated_value', 'url_guard_rebind_invalidates_proof',
                 'url_percent_quoted_code_is_inert', 'url_source_suppression_does_not_erase_flow',
                 'path_direct', 'path_safe_named_identity', 'path_literal_overwrite',
                 'path_real_containment_of_sink_value', 'path_prefix_without_separator_allows_sibling',
                 'path_checks_expanded_value_but_uses_raw_value', 'path_write_content_is_not_a_path_argument')
        for name in names:
            case = BY_NAME[name]
            directory = self.artifact / name
            directory.mkdir(exist_ok=True)
            target = directory / 'selected source.rb'
            target.write_text(case.source)
            # A sibling source is intentionally unsafe and must not enter a selected-file scan.
            (directory / 'unselected.rb').write_text('File.read(params[:file])\n')
            for fmt in ('json', 'sarif'):
                with self.subTest(case=name, format=fmt):
                    result, payload = self.scan(directory / fmt, target, fmt)
                    self.assert_findings(result, payload, case, fmt, target)
                    print('RUBY_TAINT_PUBLIC', name, fmt, 'PASS', flush=True)

    def test_response_header_flow_module_and_meta_json_sarif(self):
        names = {'header_direct', 'header_literal_overwrite', 'header_safe_named_identity',
                 'header_selected_sink_helper', 'header_clean_helper', 'header_response_alias',
                 'header_local_hash_is_not_response', 'header_partial_delete_is_unsafe',
                 'header_single_quoted_escapes_are_not_crlf', 'header_html_escape_does_not_remove_crlf',
                 'header_regex_guard', 'header_guard_on_unrelated_value',
                 'header_sanitized_alias_mutation', 'header_source_suppression_keeps_flow'}
        for case in (case for case in HEADER_CASES if case.name in names):
            directory = self.artifact / case.name
            directory.mkdir(exist_ok=True)
            target = directory / 'selected source.rb'
            target.write_text(case.source)
            (directory / 'unselected.rb').write_text('headers["X-Unselected"] = params[:name]\n')
            for module in (False, True):
                for fmt in ('json', 'sarif'):
                    with self.subTest(case=case.name, module=module, format=fmt):
                        result, payload = self.scan(directory / f'{module}-{fmt}', target, fmt, module=module)
                        self.assertEqual(result.returncode, int(bool(case.lines)), (result.stdout, result.stderr))
                        if fmt == 'json':
                            self.assertEqual(payload['status'], 'ok', payload)
                            self.assertEqual(payload['critical'] if module else payload['totals']['critical'],
                                             len(case.lines), payload)
                            rows = [row for row in payload['findings']
                                    if row['rule' if module else 'rule_id'] == HEADER]
                            self.assertEqual([row['line'] for row in rows], list(case.lines), payload)
                            for row in rows:
                                self.assertEqual(Path(row['path' if module else 'file']).name, target.name)
                                self.assertEqual(row['extras']['taint_path'][-1]['kind'], 'sink', row)
                        else:
                            rows = [row for run in payload['runs'] for row in run.get('results', [])]
                            self.assertEqual([(row['ruleId'], row['locations'][0]['physicalLocation']['region']['startLine'])
                                              for row in rows if row['ruleId'] == HEADER],
                                             [(HEADER, line) for line in case.lines], payload)
                        print('RUBY_HEADER_PUBLIC', case.name, module, fmt, 'PASS', flush=True)

    def test_redirect_header_identity_module_and_meta_json_sarif(self):
        names = {'redirect_header_alias_assignment', 'redirect_response_alias_headers',
                 'redirect_header_selected_sink_helper', 'redirect_header_selected_return_helper',
                 'redirect_header_bound_key', 'redirect_header_merge_location',
                 'redirect_header_implicit_mapping', 'redirect_header_keyword_mapping',
                 'redirect_header_implicit_later_overwrite', 'redirect_header_literal_later_overwrite',
                 'redirect_header_update_helper_mapping', 'redirect_header_guard_unrelated_value',
                 'redirect_header_target_overwrite', 'redirect_header_guard_exact_value',
                 'redirect_header_local_hash', 'redirect_header_request_receiver',
                 'redirect_header_detached_dup', 'redirect_header_shadowed_accessor',
                 'redirect_header_sink_suppression'}
        for case in (case for case in REDIRECT_HEADER_CASES if case.name in names):
            directory = self.artifact / case.name
            directory.mkdir(exist_ok=True)
            target = directory / 'selected source.rb'
            target.write_text(case.source)
            (directory / 'unselected.rb').write_text('redirect_to params[:next]\n')
            for module in (False, True):
                for fmt in ('json', 'sarif'):
                    with self.subTest(case=case.name, module=module, format=fmt):
                        result, payload = self.scan(directory / f'{module}-{fmt}', target, fmt, module=module)
                        self.assertEqual(result.returncode, int(bool(case.lines)), (result.stdout, result.stderr))
                        if fmt == 'json':
                            self.assertEqual(payload['status'], 'ok', payload)
                            self.assertEqual(payload['critical'] if module else payload['totals']['critical'],
                                             len(case.lines), payload)
                            field = 'rule' if module else 'rule_id'
                            rows = [row for row in payload['findings'] if row[field] == REDIRECT_HEADER]
                            self.assertEqual([row['line'] for row in rows], list(case.lines), payload)
                        else:
                            rows = [row for run in payload['runs'] for row in run.get('results', [])]
                            self.assertEqual([(row['ruleId'], row['locations'][0]['physicalLocation']['region']['startLine'])
                                              for row in rows if row['ruleId'] == REDIRECT_HEADER],
                                             [(REDIRECT_HEADER, line) for line in case.lines], payload)
                            self.assertFalse(any(invocation.get('executionSuccessful') is False
                                                 for run in payload['runs']
                                                 for invocation in run.get('invocations', [])), payload)
                        print('RUBY_REDIRECT_HEADER_PUBLIC', case.name, module, fmt, 'PASS', flush=True)

    def test_redirect_header_cache_and_policy(self):
        directory = self.artifact / 'redirect-header-cache-policy'
        directory.mkdir()
        target = directory / 'handler.rb'
        for attempt, source, expected in (
                (0, 'output = response.headers\noutput["Location"] = params[:next]', 1),
                (1, 'output = response.headers\noutput["Location"] = params[:next]', 1),
                (2, 'output = response.headers\noutput["Location"] = "/home"', 0),
                (3, 'output = response.headers\noutput["Location"] = "/home"', 0)):
            if attempt in (0, 2):
                target.write_text(source + '\n')
            result, payload = self.scan(directory / str(attempt), target)
            self.assertEqual(result.returncode, expected, (result.stdout, result.stderr))
            self.assertEqual((payload['status'], payload['totals']['critical']), ('ok', expected), payload)
            self.assertEqual(payload['scanners'][0]['extras']['profile']['cache_hits'], int(attempt in (1, 3)), payload)
        for label, suffix, options, expected in (
                ('suppressed', ' # ubs:ignore[ruby.redirect.open]', (), 0),
                ('unrelated', ' # ubs:ignore[ruby.header-injection.response]', (), 1),
                ('skipped', '', ('--skip=6',), 0)):
            target.write_text('output = response.headers\noutput["Location"] = params[:next]' + suffix + '\n')
            result, payload = self.scan(directory / label, target, extra=options, module=True)
            self.assertEqual(result.returncode, expected, (result.stdout, result.stderr))
            self.assertEqual((payload['status'], payload['critical']), ('ok', expected), payload)

        target.write_text('fields = {"Location" => params[:next]}\n'
                          'fields["X-Name"] = "fixed"\n'
                          'response.headers.update(fields)\n')
        for attempt, fmt in enumerate(('json', 'json', 'sarif')):
            result, payload = self.scan(directory / f'partial-{attempt}', target, fmt)
            self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
            if fmt == 'json':
                self.assertEqual(payload['status'], 'partial', payload)
                self.assertTrue(any(row.get('module_error') == 'ANALYZER_ERROR'
                                    for row in payload['failed_modules']), payload)
            else:
                self.assertTrue(all(invocation['executionSuccessful'] is False
                                    for run in payload['runs'] for invocation in run['invocations']), payload)

    def test_response_header_cache_suppression_and_partial(self):
        directory = self.artifact / 'header-cache-policy'
        directory.mkdir()
        target = directory / 'handler.rb'
        for attempt, source, expected in (
                (0, 'headers["X-Name"] = params[:name]', 1),
                (1, 'headers["X-Name"] = params[:name]', 1),
                (2, r'headers["X-Name"] = params[:name].delete("\r\n")', 0),
                (3, r'headers["X-Name"] = params[:name].delete("\r\n")', 0)):
            if attempt in (0, 2):
                target.write_text(source + '\n')
            result, payload = self.scan(directory / str(attempt), target)
            self.assertEqual(result.returncode, expected, (result.stdout, result.stderr))
            self.assertEqual((payload['status'], payload['totals']['critical']), ('ok', expected), payload)
            self.assertEqual(payload['scanners'][0]['extras']['profile']['cache_hits'], int(attempt in (1, 3)), payload)
        for label, suffix, options, expected in (
                ('suppressed', ' # ubs:ignore[ruby.header-injection.response]', (), 0),
                ('unrelated', ' # ubs:ignore[ruby.redirect.open]', (), 1),
                ('skipped', '', ('--skip=6',), 0)):
            target.write_text('headers["X-Name"] = params[:name]' + suffix + '\n')
            result, payload = self.scan(directory / label, target, extra=options, module=True)
            self.assertEqual(result.returncode, expected, (result.stdout, result.stderr))
            self.assertEqual((payload['status'], payload['critical']), ('ok', expected), payload)
        target.write_text('def show\n  headers["X-Name"] = params[:name]\n')
        for attempt, fmt in enumerate(('json', 'json', 'sarif')):
            result, payload = self.scan(directory / f'partial-{attempt}', target, fmt)
            self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
            if fmt == 'json':
                self.assertEqual(payload['status'], 'partial', payload)
                self.assertTrue(any(row.get('module_error') == 'ANALYZER_ERROR'
                                    for row in payload['failed_modules']), payload)
            else:
                self.assertTrue(all(invocation['executionSuccessful'] is False
                                    for run in payload['runs'] for invocation in run['invocations']), payload)

    def test_sql_query_binding_reaches_module_and_meta_json_sarif(self):
        names = ('sql_exec_query_binds_do_not_fix_query_text', 'sql_genuine_query_binds',
                 'sql_connection_helper_argument', 'sql_with_connection_binds_callback_receiver',
                 'sql_arel_real_named_bindings', 'sql_arel_bind_slot_raw_node_is_sql',
                 'sql_model_connection_override_is_local', 'sql_relation_compilation_preserves_bound_values',
                 'sql_root_qualified_arel_bypasses_local_shadow', 'sql_model_receiver_joined_override_and_framework')
        for name in names:
            case = BY_NAME[name]
            directory = self.artifact / name
            directory.mkdir(exist_ok=True)
            target = directory / 'selected source.rb'
            target.write_text(case.source)
            (directory / 'unselected.rb').write_text('ActiveRecord::Base.connection.execute(params[:unselected])\n')
            for module in (False, True):
                for fmt in ('json', 'sarif'):
                    with self.subTest(case=name, module=module, format=fmt):
                        result, payload = self.scan(directory / f'{module}-{fmt}', target, fmt, module=module)
                        if module and fmt == 'json':
                            self.assertEqual(result.returncode, int(bool(case.lines)), (result.stdout, result.stderr))
                            self.assertEqual((payload['status'], payload['critical']), ('ok', len(case.lines)), payload)
                            records = [row for row in payload['findings'] if row['rule'] in TARGET_RULES]
                            self.assertEqual([(row['rule'], row['line']) for row in records],
                                             [(SQL, line) for line in case.lines], payload)
                            for record in records:
                                self.assertEqual(Path(record['path']).name, target.name, record)
                                self.assertEqual(record['extras']['query_argument'], 0, record)
                                self.assertEqual(record['extras']['taint_path'][-1]['kind'], 'sink', record)
                        else:
                            self.assert_findings(result, payload, case, fmt, target)

    def test_sql_cache_edit_suppression_and_security_category(self):
        directory = self.artifact / 'sql-cache-policy'
        directory.mkdir()
        target = directory / 'handler.rb'
        unsafe = BY_NAME['sql_connection_helper_argument']
        safe = Case('sql_edited_binding', SQL, unsafe.source.replace('params[:sql]', "'SELECT 1'"), ())
        for index, case in enumerate((unsafe, unsafe, safe, safe)):
            if index in (0, 2):
                target.write_text(case.source)
            result, payload = self.scan(directory / str(index), target)
            self.assert_findings(result, payload, case, 'json', target)
            self.assertEqual(payload['scanners'][0]['extras']['profile']['cache_hits'], int(index in (1, 3)), payload)
        for label, suffix, options, count in (
                ('suppressed', ' # ubs:ignore[ruby.security.sql-injection]', (), 0),
                ('unrelated', ' # ubs:ignore[ruby.taint.path_traversal]', (), 1),
                ('bare', ' # ubs:ignore all findings on this statement', (), 0),
                ('skipped', '', ('--skip=6',), 0)):
            target.write_text('ActiveRecord::Base.connection.execute(params[:sql])' + suffix + '\n')
            result, payload = self.scan(directory / label, target, extra=options, module=True)
            self.assertEqual(result.returncode, count, (result.stdout, result.stderr))
            self.assertEqual((payload['status'], payload['critical']), ('ok', count), payload)
            self.assertEqual([(row['rule'], row['line']) for row in payload['findings'] if row['rule'] in TARGET_RULES],
                             [(SQL, 1)] if count else [], payload)

    def test_sql_unresolved_context_remains_partial_with_proven_findings(self):
        for case in SQL_BOUNDARIES:
            directory = self.artifact / case.name
            directory.mkdir()
            target = directory / 'handler.rb'
            target.write_text(case.source)
            for attempt, fmt in enumerate(('json', 'json', 'sarif')):
                result, payload = self.scan(directory / str(attempt), target, fmt)
                self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
                if fmt == 'json':
                    self.assertEqual(payload['status'], 'partial', payload)
                    self.assertTrue(any(row.get('language') == 'ruby' and row.get('module_error') == 'ANALYZER_ERROR'
                                        for row in payload['failed_modules']), payload)
                    self.assertEqual([(row['rule_id'], row['line']) for row in payload['findings'] if row['rule_id'] in TARGET_RULES],
                                     [(SQL, line) for line in case.lines], payload)
                else:
                    invocations = [item for run in payload['runs'] for item in run.get('invocations', [])]
                    self.assertTrue(invocations, payload)
                    self.assertTrue(all(not item['executionSuccessful'] and item['exitCode'] == 2 for item in invocations), payload)
                    rows = [row for run in payload['runs'] for row in run.get('results', []) if row['ruleId'] in TARGET_RULES]
                    self.assertEqual([(row['ruleId'], row['locations'][0]['physicalLocation']['region']['startLine']) for row in rows],
                                     [(SQL, line) for line in case.lines], payload)

    def test_warm_cache_and_same_file_helper_edit_invalidate_answers(self):
        directory = self.artifact / 'cache-edit'
        directory.mkdir()
        target = directory / 'handler.rb'
        unsafe = BY_NAME['url_safe_named_identity']
        safe = Case('same_binding_constant_return', URL,
                    unsafe.source.replace('  value\n', "  'https://api.example.com/health'\n"), ())
        for index, case in enumerate((unsafe, unsafe, safe, safe)):
            if index in (0, 2):
                target.write_text(case.source)
            result, payload = self.scan(directory / str(index), target)
            self.assert_findings(result, payload, case, 'json', target)
            profile = payload['scanners'][0]['extras']['profile']
            self.assertEqual(profile['cache_hits'], int(index in (1, 3)), payload)

    def test_block_return_contracts_reach_json_and_sarif(self):
        names = ('url_map_result_reaches_sink', 'url_map_constant_result_is_clean',
                 'url_map_next_value_reaches_sink', 'url_tap_returns_receiver',
                 'url_tap_ignores_tainted_block_result', 'url_each_returns_original_values',
                 'url_then_returns_block_value', 'url_then_constant_result_is_clean',
                 'path_map_result_reaches_sink', 'path_tap_returns_receiver')
        for name in names:
            case = BY_NAME[name]
            directory = self.artifact / name
            directory.mkdir(exist_ok=True)
            target = directory / 'selected source.rb'
            target.write_text(case.source)
            for fmt in ('json', 'sarif'):
                with self.subTest(case=name, format=fmt):
                    result, payload = self.scan(directory / fmt, target, fmt)
                    self.assert_findings(result, payload, case, fmt, target)

    def test_api_argument_positions_reach_json_and_sarif(self):
        for case in (case for case in CASES if case.name.startswith('api_')):
            directory = self.artifact / case.name
            directory.mkdir(exist_ok=True)
            target = directory / 'selected source.rb'
            target.write_text(case.source)
            for fmt in ('json', 'sarif'):
                with self.subTest(case=case.name, format=fmt):
                    result, payload = self.scan(directory / fmt, target, fmt)
                    self.assert_findings(result, payload, case, fmt, target)

    def test_pathname_receivers_reach_module_and_runner_reports(self):
        names = ('pathname_direct_read', 'pathname_fixed_path_with_request_body',
                 'pathname_join_is_not_containment', 'pathname_selected_sink_helper',
                 'pathname_rename_destination_is_a_path', 'pathname_constant_alias',
                 'pathname_validated_string_constructor', 'pathname_shadowed_class_is_not_filesystem')
        for name in names:
            case = BY_NAME[name]
            directory = self.artifact / name
            directory.mkdir(exist_ok=True)
            selected = directory / 'selected source.rb'
            selected.write_text(case.source)
            (directory / 'unselected.rb').write_text('Pathname.new(params[:file]).read\n')
            for module in (False, True):
                for fmt in ('json', 'sarif'):
                    with self.subTest(case=name, module=module, format=fmt):
                        result, payload = self.scan(directory / f'{module}-{fmt}', selected, fmt, module=module)
                        if module and fmt == 'json':
                            self.assertEqual(result.returncode, int(bool(case.lines)), (result.stdout, result.stderr))
                            self.assertEqual(payload['status'], 'ok', payload)
                            self.assertEqual(payload['critical'], len(case.lines), payload)
                            findings = payload['findings']
                            self.assertEqual(sorted((row['rule'], row['line']) for row in findings
                                                    if row['rule'] in TARGET_RULES),
                                             [(case.rule, line) for line in case.lines], payload)
                        else:
                            self.assert_findings(result, payload, case, fmt, selected)

    def test_native_guard_overrides_reach_module_and_runner_reports(self):
        self.check_native_guard_public(('guard_array_membership', 'guard_string_prefix',
                                        'guard_header_conversion', 'guard_redirect_conversion'))

    def test_native_guard_controls_and_partial_reports(self):
        self.check_native_guard_public(('guard_array_class_singleton_control', 'guard_native_path',
                                        'guard_dot_equality', 'guard_array_singleton'))

    def check_native_guard_public(self, names):
        cases = {case.name: case for case in NATIVE_GUARD_CASES}
        boundary_name, boundary_source, boundary_lines = NATIVE_GUARD_BOUNDARIES[0]
        cases[boundary_name] = Case(boundary_name, URL,
            'Net::HTTP.get(URI.parse(params[:prior]))\n' + boundary_source, boundary_lines)
        # Ordinary full scans also report the existing core-class warning and
        # numeric notes. Keep those identities, sites and totals in the oracle.
        other_findings = {
            'guard_array_membership': [('ruby.variables.monkey-patch', 1, 1, 'warning')],
            'guard_string_prefix': [('ruby.variables.monkey-patch', 1, 1, 'warning'),
                                    ('ruby.numeric.division-operations', 6, 1, 'info')],
            'guard_header_conversion': [('ruby.variables.monkey-patch', 1, 1, 'warning')],
            'guard_redirect_conversion': [('ruby.variables.monkey-patch', 1, 1, 'warning'),
                                          ('ruby.numeric.division-operations', 3, 1, 'info')],
            'guard_array_class_singleton_control': [('ruby.variables.monkey-patch', 1, 1, 'warning')],
            'guard_native_path': [('ruby.numeric.division-operations', 1, 1, 'info')],
            'guard_dot_equality': [('ruby.variables.monkey-patch', 1, 1, 'warning'),
                                   ('ruby.numeric.division-operations', 8, 1, 'info')],
            'guard_array_singleton': [],
        }
        for name in names:
            case = cases[name]
            partial = name == boundary_name
            directory = self.artifact / name
            directory.mkdir()
            selected = directory / 'selected.rb'
            selected.write_text(case.source)
            (directory / 'unselected.rb').write_text('Net::HTTP.get(URI.parse(params[:unselected]))\n')
            expected = [(case.rule, line, 1, 'critical') for line in case.lines] + other_findings[name]
            for module in (False, True):
                for fmt in ('json', 'sarif'):
                    with self.subTest(case=name, module=module, format=fmt):
                        result, payload = self.scan(directory / f'{module}-{fmt}', selected, fmt, module=module)
                        self.assertEqual(result.returncode, 2 if partial else int(bool(case.lines)),
                                         (result.stdout, result.stderr))
                        if fmt == 'json':
                            self.assertEqual(payload['status'], 'partial' if partial else 'ok', payload)
                            counts = payload if module else payload['totals']
                            self.assertEqual(tuple(counts[key] for key in ('files', 'critical', 'warning', 'info')),
                                             (1, len(case.lines), sum(row[3] == 'warning' for row in expected),
                                              sum(row[3] == 'info' for row in expected)), payload)
                            rows = payload['findings']
                            actual = [(row['rule' if module else 'rule_id'], row['line'], row['col'], row['severity'])
                                      for row in rows]
                            for row in rows:
                                self.assertEqual(Path(row.get('path', row.get('file'))).name, selected.name, row)
                            if not module:
                                self.assertEqual(bool(payload['failed_modules']), partial, payload)
                        else:
                            self.assertEqual(payload['version'], '2.1.0', payload)
                            rows = [row for run in payload['runs'] for row in run.get('results', [])]
                            actual = []
                            for row in rows:
                                physical = row['locations'][0]['physicalLocation']
                                actual.append((row['ruleId'], physical['region']['startLine'],
                                               physical['region']['startColumn'],
                                               {'error': 'critical', 'warning': 'warning', 'note': 'info'}[row['level']]))
                                self.assertEqual(Path(physical['artifactLocation']['uri']).name, selected.name, row)
                            invocations = [item for run in payload['runs'] for item in run.get('invocations', [])]
                            if partial:
                                self.assertTrue(any(not item['executionSuccessful'] and item.get('exitCode') == 2
                                                    for item in invocations), payload)
                            else:
                                self.assertTrue(all(item['executionSuccessful'] for item in invocations), payload)
                        self.assertEqual(sorted(actual), sorted(expected), payload)
                        if partial:
                            self.assertIn('sanitizer guard dispatch', json.dumps(payload), payload)
                        print('RUBY_GUARD_PUBLIC_PASS', name, 'module' if module else 'runner', fmt, flush=True)

    def test_shared_uri_mutations_reach_module_and_runner_reports(self):
        self.check_shared_uri_public(('uri_shared_copy_host', 'uri_shared_initially_literal',
                                      'uri_shared_object_helper', 'uri_shared_mutable_scheme'))

    def test_shared_uri_detachment_and_partial_reports(self):
        self.check_shared_uri_public(('uri_shared_setter_detaches', 'uri_shared_string_copy_detaches',
                                      'uri_shared_scheme_setter_copies_rhs', 'uri_compound_conditional_clean'))

    def check_shared_uri_public(self, names):
        cases = {case.name: case for case, _ in URI_SHARED_CASES + URI_COMPOUND_CLEAN_BOUNDARIES}
        partial_names = {case.name for case, _ in URI_COMPOUND_CLEAN_BOUNDARIES}
        for name in names:
            case, partial = cases[name], name in partial_names
            directory = self.artifact / name
            directory.mkdir()
            selected = directory / 'selected.rb'
            selected.write_text(case.source)
            (directory / 'unselected.rb').write_text('Net::HTTP.get(URI.parse(params[:unselected]))\n')
            expected = [(URL, line, 1, 'critical') for line in case.lines]
            for module in (False, True):
                for fmt in ('json', 'sarif'):
                    with self.subTest(case=name, module=module, format=fmt):
                        result, payload = self.scan(directory / f'{module}-{fmt}', selected, fmt, module=module)
                        self.assertEqual(result.returncode, 2 if partial else int(bool(case.lines)),
                                         (result.stdout, result.stderr))
                        if fmt == 'json':
                            self.assertEqual(payload['status'], 'partial' if partial else 'ok', payload)
                            counts = payload if module else payload['totals']
                            self.assertEqual(tuple(counts[key] for key in ('files', 'critical', 'warning', 'info')),
                                             (1, len(case.lines), 0, 0), payload)
                            rows = payload['findings']
                            actual = [(row['rule' if module else 'rule_id'], row['line'], row['col'], row['severity'])
                                      for row in rows]
                            for row in rows:
                                self.assertEqual(Path(row.get('path', row.get('file'))).name, selected.name, row)
                            if not module:
                                self.assertEqual(bool(payload['failed_modules']), partial, payload)
                        else:
                            self.assertEqual(payload['version'], '2.1.0', payload)
                            rows = [row for run in payload['runs'] for row in run.get('results', [])]
                            actual = []
                            for row in rows:
                                physical = row['locations'][0]['physicalLocation']
                                actual.append((row['ruleId'], physical['region']['startLine'],
                                               physical['region']['startColumn'],
                                               {'error': 'critical', 'warning': 'warning', 'note': 'info'}[row['level']]))
                                self.assertEqual(Path(physical['artifactLocation']['uri']).name, selected.name, row)
                            invocations = [item for run in payload['runs'] for item in run.get('invocations', [])]
                            if partial:
                                self.assertTrue(any(not item['executionSuccessful'] and item.get('exitCode') == 2
                                                    for item in invocations), payload)
                            else:
                                self.assertTrue(all(item['executionSuccessful'] for item in invocations), payload)
                        self.assertEqual(sorted(actual), sorted(expected), payload)
                        if partial:
                            self.assertIn('compound URI component assignment', json.dumps(payload), payload)
                        print('RUBY_URI_SHARED_PUBLIC_PASS', name, 'module' if module else 'runner', fmt, flush=True)

    def test_constant_receiver_identity_reaches_json_and_sarif(self):
        for case in CONSTANT_RECEIVER_CASES:
            directory = self.artifact / case.name
            directory.mkdir()
            selected = directory / 'input.rb'
            selected.write_text(case.source)
            for fmt in ('json', 'sarif'):
                with self.subTest(case=case.name, format=fmt):
                    result, payload = self.scan(directory / fmt, selected, fmt)
                    self.assert_findings(result, payload, case, fmt, selected)

    def test_literal_constant_identity_reaches_json_and_sarif(self):
        for case in LITERAL_CONSTANT_CASES:
            directory = self.artifact / case.name
            directory.mkdir()
            selected = directory / 'input.rb'
            selected.write_text(case.source)
            for fmt in ('json', 'sarif'):
                with self.subTest(case=case.name, format=fmt):
                    result, payload = self.scan(directory / fmt, selected, fmt)
                    self.assert_findings(result, payload, case, fmt, selected)

    def test_existing_literal_allowlist_fixtures_are_complete_in_public_reports(self):
        for relative in ('ruby/open_redirect_clean/redirects.rb', 'ruby/ssrf_clean/request_urls.rb'):
            target = ROOT / 'test-suite' / relative
            for module in (False, True):
                for fmt in ('json', 'sarif'):
                    with self.subTest(fixture=relative, module=module, format=fmt):
                        directory = self.artifact / target.parent.name / ('module' if module else 'meta') / fmt
                        result, payload = self.scan(directory, target, fmt, module=module)
                        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
                        if fmt == 'json':
                            self.assertEqual(payload['status'], 'ok', payload)
                            counts = payload if module else payload['totals']
                            self.assertEqual((counts['critical'], counts['warning']), (0, 0), payload)
                            self.assertFalse([row for row in payload['findings']
                                              if row.get('rule', row.get('rule_id')) in TARGET_RULES], payload)
                            if not module:
                                self.assertEqual(payload['failed_modules'], [], payload)
                        else:
                            self.assertFalse([row for run in payload['runs'] for row in run.get('results', [])
                                              if row['ruleId'] in TARGET_RULES
                                              or row.get('level', 'warning') in {'error', 'warning'}], payload)
                            invocations = [item for run in payload['runs'] for item in run.get('invocations', [])]
                            self.assertTrue(all(item['executionSuccessful'] and item.get('exitCode', 0) == 0
                                                for item in invocations), payload)

    def test_constant_receiver_boundaries_retain_findings_and_partial_status(self):
        for case in CONSTANT_RECEIVER_BOUNDARIES:
            directory = self.artifact / case.name
            directory.mkdir()
            selected = directory / 'input.rb'
            selected.write_text(case.source)
            for fmt in ('json', 'sarif'):
                with self.subTest(case=case.name, format=fmt):
                    result, payload = self.scan(directory / fmt, selected, fmt)
                    self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
                    if fmt == 'json':
                        self.assertEqual(payload['status'], 'partial', payload)
                        self.assertTrue(any(row.get('language') == 'ruby'
                                            and row.get('module_error') == 'ANALYZER_ERROR'
                                            for row in payload['failed_modules']), payload)
                        actual = [(row['rule_id'], row['line']) for row in payload['findings']
                                  if row['rule_id'] in TARGET_RULES]
                    else:
                        invocations = [item for run in payload['runs'] for item in run.get('invocations', [])]
                        self.assertTrue(invocations, payload)
                        self.assertTrue(all(not item['executionSuccessful'] and item['exitCode'] == 2
                                            for item in invocations), payload)
                        actual = [(row['ruleId'], row['locations'][0]['physicalLocation']['region']['startLine'])
                                  for run in payload['runs'] for row in run.get('results', [])
                                  if row['ruleId'] in TARGET_RULES]
                    self.assertEqual(sorted(actual), [(case.rule, line) for line in case.lines], payload)

    def test_execution_and_static_dispatch_reach_json_and_sarif(self):
        names = ('execution_sinatra_eval', 'execution_instance_eval', 'execution_class_eval',
                 'execution_module_eval', 'execution_selected_helper', 'execution_static_send_to_eval',
                 'execution_send', 'execution_public_send', 'execution_dunder_send',
                 'execution_define_method', 'execution_selector_overwrite', 'execution_backticks',
                 'execution_percent_command', 'execution_lexical_decoys',
                 'dispatch_literal_symbol_path', 'dispatch_literal_string_path',
                 'dispatch_literal_symbol_url', 'dispatch_literal_clean_path',
                 'dispatch_selector_helper', 'dispatch_selected_sink_helper',
                 'dispatch_selected_constant_helper', 'dispatch_local_send_override',
                 'dispatch_request_receiver_fixed_method', 'dispatch_request_receiver_safe_leaf')
        for name in names:
            case = BY_NAME[name]
            directory = self.artifact / name
            directory.mkdir(exist_ok=True)
            target = directory / 'selected source.rb'
            target.write_text(case.source)
            for fmt in ('json', 'sarif'):
                with self.subTest(case=case.name, format=fmt):
                    result, payload = self.scan(directory / fmt, target, fmt)
                    self.assert_findings(result, payload, case, fmt, target)

    def test_module_execution_counts_and_cache_remain_consistent(self):
        directory = self.artifact / 'execution-cache'
        directory.mkdir()
        target = directory / 'handler.rb'
        target.write_text(BY_NAME['execution_sinatra_eval'].source)
        for attempt, fmt in enumerate(('json', 'json', 'sarif')):
            result, payload = self.scan(directory / str(attempt), target, fmt, module=True)
            self.assertEqual(result.returncode, 1, (result.stdout, result.stderr))
            if fmt == 'json':
                self.assertEqual(payload['status'], 'ok', payload)
                self.assertEqual(payload['critical'], 1, payload)
                self.assertEqual(payload['extras']['profile']['cache_hits'], int(attempt == 1), payload)
                records = [row for row in payload['findings'] if row['rule'] == EVAL]
                self.assertEqual(len(records), 1, payload)
                self.assertEqual(records[0]['line'], 3, records)
                self.assertIs(records[0]['extras']['terminal_sink'], True, records)
            else:
                rows = [row for run in payload['runs'] for row in run.get('results', []) if row['ruleId'] == EVAL]
                self.assertEqual(len(rows), 1, payload)
                self.assertEqual(rows[0]['level'], 'error', payload)
        target.write_text(BY_NAME['execution_selector_overwrite'].source)
        result, payload = self.scan(directory / 'edited', target, module=True)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual((payload['status'], payload['critical']), ('ok', 0), payload)
        self.assertEqual(payload['extras']['profile']['cache_hits'], 0, payload)

    def test_execution_suppression_and_security_category(self):
        directory = self.artifact / 'execution-policy'
        directory.mkdir()
        target = directory / 'handler.rb'
        for suffix, source, extra, expected in (
                ('suppressed', BY_NAME['execution_matching_suppression'].source, (), 0),
                ('unrelated', BY_NAME['execution_unrelated_suppression'].source, (), 1),
                ('disabled', BY_NAME['execution_public_send'].source, ('--skip=6',), 0)):
            target.write_text(source)
            result, payload = self.scan(directory / suffix, target, extra=extra, module=True)
            self.assertEqual(result.returncode, expected, (result.stdout, result.stderr))
            self.assertEqual((payload['status'], payload['critical']), ('ok', expected), payload)
            self.assertEqual([(row['rule'], row['line']) for row in payload['findings'] if row['rule'] in TARGET_RULES],
                             [(DISPATCH, 1)] if expected else [], payload)

    def test_unknown_dispatch_still_reports_partial_with_other_findings(self):
        for case in UNRESOLVED_DISPATCH_CASES:
            directory = self.artifact / case.name
            directory.mkdir()
            target = directory / 'handler.rb'
            target.write_text(case.source)
            for fmt in ('json', 'sarif'):
                with self.subTest(case=case.name, format=fmt):
                    result, payload = self.scan(directory / fmt, target, fmt, module=True)
                    self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
                    self.assertIn('dispatch target is unresolved', result.stderr)
                    if fmt == 'json':
                        self.assertEqual(payload['status'], 'partial', payload)
                        self.assertEqual(payload['module_error'], 'ANALYZER_ERROR', payload)
                        self.assertEqual([(row['rule'], row['line']) for row in payload['findings'] if row['rule'] in TARGET_RULES],
                                         [(case.rule, line) for line in case.lines], payload)
                    else:
                        invocations = [item for run in payload['runs'] for item in run.get('invocations', [])]
                        self.assertTrue(invocations, payload)
                        self.assertTrue(all(not invocation['executionSuccessful'] for invocation in invocations), payload)
                        rows = [row for run in payload['runs'] for row in run.get('results', [])]
                        self.assertEqual([(row['ruleId'], row['locations'][0]['physicalLocation']['region']['startLine'])
                                          for row in rows if row['ruleId'] in TARGET_RULES],
                                         [(case.rule, line) for line in case.lines], payload)

    def test_alias_mutation_and_copy_identity_reach_json_and_sarif(self):
        for case in (case for case in CASES if case.name.startswith('alias_')):
            directory = self.artifact / case.name
            directory.mkdir(exist_ok=True)
            target = directory / 'selected source.rb'
            target.write_text(case.source)
            for fmt in ('json', 'sarif'):
                with self.subTest(case=case.name, format=fmt):
                    result, payload = self.scan(directory / fmt, target, fmt)
                    self.assert_findings(result, payload, case, fmt, target)

    def test_numbered_parameter_flow_reaches_json_and_sarif(self):
        for case in (case for case in CASES if case.name.startswith('numbered_')):
            directory = self.artifact / case.name
            directory.mkdir(exist_ok=True)
            target = directory / 'selected source.rb'
            target.write_text(case.source)
            for fmt in ('json', 'sarif'):
                with self.subTest(case=case.name, format=fmt):
                    result, payload = self.scan(directory / fmt, target, fmt)
                    self.assert_findings(result, payload, case, fmt, target)

    def test_numbered_parameter_boundaries_reach_json_and_sarif(self):
        for contract, case in NUMBERED_BOUNDARIES:
            directory = self.artifact / case.name
            directory.mkdir(exist_ok=True)
            target = directory / 'selected source.rb'
            target.write_text(case.source)
            for fmt in ('json', 'sarif'):
                with self.subTest(case=case.name, format=fmt):
                    result, payload = self.scan(directory / fmt, target, fmt)
                    if contract == 'unsafe_or_incomplete' and result.returncode != 2:
                        self.assert_findings(result, payload, case, fmt, target)
                        continue
                    self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
                    if fmt == 'json':
                        self.assertEqual(payload['status'], 'partial', payload)
                        self.assertTrue(any(row.get('language') == 'ruby' and row.get('module_error') == 'ANALYZER_ERROR'
                                            for row in payload.get('failed_modules', [])), payload)
                    else:
                        invocations = [item for run in payload['runs'] for item in run.get('invocations', [])]
                        self.assertTrue(invocations, payload)
                        for invocation in invocations:
                            self.assertIs(invocation['executionSuccessful'], False, payload)
                            self.assertEqual(invocation['exitCode'], 2, payload)

    def test_malformed_source_remains_partial_on_repeated_scans(self):
        directory = self.artifact / 'malformed-public'
        directory.mkdir()
        target = directory / 'handler.rb'
        target.write_text('def fetch(params)\n  Net::HTTP.get(URI.parse(params[:url]))\n')
        for attempt in range(2):
            result, payload = self.scan(directory / str(attempt), target)
            self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
            self.assertEqual(payload['status'], 'partial', payload)
            self.assertTrue(any(row.get('language') == 'ruby' and row.get('module_error') == 'ANALYZER_ERROR'
                                for row in payload.get('failed_modules', [])), payload)


HEADER = 'ruby.header-injection.response'
HEADER_CASES = (
    Case('header_direct', HEADER, 'headers["X-Name"] = params[:name]', (1,)),
    Case('header_literal_overwrite', HEADER, '''
        value = params[:name]
        value = "fixed"
        headers["X-Name"] = value''', ()),
    Case('header_safe_named_identity', HEADER, '''
        def safe_header(value)
          value
        end
        headers["X-Name"] = safe_header(params[:name])''', (4,)),
    Case('header_selected_sink_helper', HEADER, '''
        def publish(value)
          response.set_header("X-Name", value)
        end
        publish(params[:name])''', (2,)),
    Case('header_clean_helper', HEADER, r'''
        def clean_header(value)
          value.to_s.delete("\r\n")
        end
        headers["X-Name"] = clean_header(params[:name])''', ()),
    Case('header_one_branch_is_unsafe', HEADER, r'''
        value = params[:name]
        if flag
          value = value.delete("\r\n")
        end
        headers["X-Name"] = value''', (5,)),
    Case('header_local_overwrite_does_not_leak_between_methods', HEADER, '''
        def first
          value = params[:name]
        end
        def second
          value = "fixed"
          headers["X-Name"] = value
        end''', ()),
    Case('header_response_alias', HEADER, '''
        output = response.headers
        output.store("X-Name", params[:name])''', (2,)),
    Case('header_local_hash_is_not_response', HEADER, '''
        headers = {}
        headers["X-Name"] = params[:name]''', ()),
    Case('header_unrelated_body_is_not_filename', HEADER,
         'send_data params[:body], filename: "report.csv"', ()),
    Case('header_filename_is_sink', HEADER,
         'send_data "body", filename: cookies[:name]', (1,)),
    Case('header_partial_delete_is_unsafe', HEADER,
         r'headers["X-Name"] = params[:name].delete("\n")', (1,)),
    Case('header_single_quoted_escapes_are_not_crlf', HEADER,
         r'''headers["X-Name"] = params[:name].delete('\r\n')''', (1,)),
    Case('header_html_escape_does_not_remove_crlf', HEADER,
         'headers["X-Name"] = CGI.escape_html(params[:name])', (1,)),
    Case('header_gsub_crlf_pair_leaves_isolated_newlines', HEADER,
         r'headers["X-Name"] = params[:name].gsub(/\r\n/, "")', (1,)),
    Case('header_sub_removes_only_first_match', HEADER,
         r'headers["X-Name"] = params[:name].sub(/[\r\n]/, "")', (1,)),
    Case('header_negated_character_class_keeps_crlf', HEADER,
         r'headers["X-Name"] = params[:name].gsub(/[^\r\n]/, "")', (1,)),
    Case('header_unsafe_replacement', HEADER,
         r'headers["X-Name"] = params[:name].gsub(/[\r\n]/, "\n")', (1,)),
    Case('header_delete_both', HEADER,
         r'headers["X-Name"] = params[:name].delete("\r\n")', ()),
    Case('header_chained_delete', HEADER,
         r'headers["X-Name"] = params[:name].delete("\r").delete("\n")', ()),
    Case('header_gsub_both', HEADER,
         r'headers["X-Name"] = params[:name].gsub(/[\r\n]/, "")', ()),
    Case('header_tr_both', HEADER,
         r'headers["X-Name"] = params[:name].tr("\r\n", " ")', ()),
    Case('header_delete_intersection_is_not_union', HEADER,
         r'headers["X-Name"] = params[:name].delete("\r\n", "\n")', (1,)),
    Case('header_domination_guard', HEADER, r'''
        value = params[:name]
        raise "invalid" if value.include?("\r") || value.include?("\n")
        headers["X-Name"] = value''', ()),
    Case('header_regex_guard', HEADER, r'''
        value = params[:name]
        return if value.to_s.match?(/[\r\n]/)
        headers["X-Name"] = value''', ()),
    Case('header_guard_on_unrelated_value', HEADER, r'''
        value = params[:name]
        other = params[:other]
        raise "invalid" if other.match?(/[\r\n]/)
        headers["X-Name"] = value''', (4,)),
    Case('header_nonterminating_guard', HEADER, r'''
        value = params[:name]
        warn "invalid" if value.match?(/[\r\n]/)
        headers["X-Name"] = value''', (3,)),
    Case('header_guard_reassignment', HEADER, r'''
        value = params[:name]
        return if value.match?(/[\r\n]/)
        value = params[:other]
        headers["X-Name"] = value''', (4,)),
    Case('header_guard_after_write', HEADER, r'''
        value = params[:name]
        headers["X-Name"] = value
        return if value.match?(/[\r\n]/)''', (2,)),
    Case('header_safe_interpolation', HEADER, r'''
        value = params[:name].delete("\r\n")
        headers["Content-Disposition"] = "attachment; filename=#{value}"''', ()),
    Case('header_concat_reintroduces_crlf', HEADER, r'''
        value = params[:name].delete("\r\n")
        headers["X-Name"] = value + "\r\nInjected: yes"''', (2,)),
    Case('header_interpolation_reintroduces_crlf', HEADER, r'''
        value = params[:name].delete("\r\n")
        headers["X-Name"] = "#{value}\r\nInjected: yes"''', (2,)),
    Case('header_concat_reintroduces_cr_only', HEADER, r'''
        value = params[:name].delete("\r\n")
        headers["X-Name"] = "prefix\r" + value''', (2,)),
    Case('header_interpolation_reintroduces_lf_only', HEADER, r'''
        value = params[:name].delete("\r\n")
        headers["X-Name"] = "prefix\n#{value}"''', (2,)),
    Case('header_nested_literal_interpolation', HEADER, r'''
        value = params[:name].delete("\r\n")
        headers["X-Name"] = "#{value}#{"\n"}"''', (2,)),
    Case('header_composed_constant_suffix', HEADER, r'''
        suffix = "\r" + "\nInjected: yes"
        value = params[:name].delete("\r\n")
        headers["X-Name"] = value + suffix''', (3,)),
    Case('header_unresolved_literal_escape', HEADER, r'''
        value = params[:name].delete("\r\n")
        headers["X-Name"] = value + "\x0aInjected: yes"''', (2,)),
    Case('header_controls_added_after_guard', HEADER, r'''
        value = params[:name]
        return if value.match?(/[\r\n]/)
        headers["X-Name"] = "#{value}\rInjected: yes"''', (3,)),
    Case('header_safe_concat', HEADER, r'''
        value = params[:name].delete("\r\n")
        headers["X-Name"] = "prefix" + value + ".txt"''', ()),
    Case('header_sanitizer_inside_interpolation', HEADER,
         r'headers["X-Name"] = "#{params[:name].delete("\r\n")}"', ()),
    Case('header_sanitized_composite_value', HEADER, r'''
        value = (params[:name] + "\r\n").delete("\r\n")
        headers["X-Name"] = "prefix" + value''', ()),
    Case('header_sanitized_constant_suffix', HEADER, r'''
        suffix = "\r\n".delete("\r\n")
        value = params[:name].delete("\r\n")
        headers["X-Name"] = value + suffix''', ()),
    Case('header_partly_sanitized_constant_suffix', HEADER, r'''
        suffix = "\r\n".delete("\r")
        value = params[:name].delete("\r\n")
        headers["X-Name"] = value + suffix''', (3,)),
    Case('header_single_quoted_suffix_is_safe', HEADER, r'''
        value = params[:name].delete("\r\n")
        headers["X-Name"] = value + '\r\n' ''', ()),
    Case('header_single_quoted_interpolation_is_inert', HEADER, r'''
        value = params[:name].delete("\r\n")
        headers["X-Name"] = value + '#{params[:name]}' ''', ()),
    Case('header_sanitize_after_reintroduction', HEADER, r'''
        value = params[:name].delete("\r\n")
        headers["X-Name"] = "#{value}\r\n".delete("\r\n")''', ()),
    Case('header_interpolated_constant_suffix', HEADER, r'''
        suffix = "#{"prefix"}\n"
        value = params[:name].delete("\r\n")
        headers["X-Name"] = value + suffix''', (3,)),
    Case('header_url_encoding', HEADER,
         'headers["X-Name"] = ERB::Util.url_encode(params[:name])', ()),
    Case('header_shadowed_encoder', HEADER, '''
        module CGI
          def self.escape(raw)
            raw
          end
        end
        headers["X-Name"] = CGI.escape(params[:name])''', (6,)),
    Case('header_sanitized_alias_mutation', HEADER, r'''
        value = params[:name].delete("\r\n")
        other = value
        other << params[:suffix]
        headers["X-Name"] = value''', (4,)),
    Case('header_location_has_separate_rule', HEADER,
         'response.headers["Location"] = params[:next]', ()),
    Case('header_merge_preserves_non_location_values', HEADER, '''
        headers.merge!({"Location" => url_from(params[:next]), "X-Name" => params[:name]})''', (1,)),
    Case('header_source_suppression_keeps_flow', HEADER, '''
        value = params[:name] # ubs:ignore ruby.header-injection.response
        headers["X-Name"] = value''', (2,)),
    Case('header_sink_suppression', HEADER,
         'headers["X-Name"] = params[:name] # ubs:ignore ruby.header-injection.response', ()),
    Case('header_lexical_decoy', HEADER,
         '''text = 'headers["X-Name"] = params[:name]' ''', ()),
)


class RubyResponseHeaderFlowTests(LoggedCase):
    def test_scoped_response_header_cases(self):
        from ubs_core.ruby_detectors import response_header_injection

        for case in HEADER_CASES:
            with self.subTest(case=case.name):
                issues = []
                started = time.monotonic()
                response_header_injection.analyze(case.source.splitlines(), issues, 'controller.rb')
                (self.artifact / (case.name + '.json')).write_text(json.dumps({
                    'case': case.name, 'source': case.source, 'expected_lines': case.lines,
                    'source_sha256': hashlib.sha256(case.source.encode()).hexdigest(),
                    'elapsed': time.monotonic() - started, 'findings': issues,
                }, indent=2) + '\n')
                self.assertEqual(tuple(row[1] for row in issues), case.lines, issues)

    def test_self_receivers_and_request_cookies(self):
        from ubs_core.ruby_detectors import response_header_injection

        for source in ('self.response.headers["X-Name"] = request.cookies[:name]',
                       'self.headers.store("X-Name", params[:name])'):
            with self.subTest(source=source):
                issues = []
                response_header_injection.analyze([source], issues, 'controller.rb')
                self.assertEqual(tuple(row[1] for row in issues), (1,), issues)

    def test_detached_header_copies_are_not_response_writes(self):
        from ubs_core.ruby_detectors import response_header_injection

        for initializer in ('response.headers.dup', 'headers.clone', 'headers.merge({})'):
            with self.subTest(initializer=initializer):
                issues = []
                source = f'copy = {initializer}\ncopy["X-Name"] = params[:name]'
                response_header_injection.analyze(source.splitlines(), issues, 'controller.rb')
                self.assertEqual(issues, [])

    def test_malformed_and_expanded_inputs_are_incomplete(self):
        from ubs_core.ruby_detectors import response_header_injection

        for source in ('def show\nheaders["X-Name"] = params[:name]',
                       'args = params[:args]\nresponse.set_header(*args)'):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, 'incomplete'):
                response_header_injection.analyze(source.splitlines(), [], 'controller.rb')

    def test_detector_failure_preserves_findings_from_other_files(self):
        from ubs_core import ruby_scan

        bad = self.artifact / 'bad.rb'
        good = self.artifact / 'good.rb'
        bad.write_text('def show\nheaders["X-Name"] = params[:name]\n')
        good.write_text('headers["X-Name"] = params[:name]\n')
        sink, errors = io.StringIO(), []
        ruby_scan.run_detectors([bad, good], sink, errors=errors)
        self.assertTrue(any('response_header_injection' in error and 'incomplete' in error for error in errors), errors)
        try:
            rows = [json.loads(line) for line in sink.getvalue().splitlines()]
        except json.JSONDecodeError as error:
            self.fail(f'Ruby detector emitted invalid JSON: {error}')
        self.assertEqual([(row['rule'], row['path'], row['line']) for row in rows], [(HEADER, str(good), 1)])
        self.assertEqual(rows[0]['extras']['taint_path'][-1]['kind'], 'sink')


class RubyArchiveExtractionFlowTests(unittest.TestCase):
    """Archive names are values; only actual writes own archive findings."""

    def check_source(self, source, expected):
        from ubs_core.ruby_detectors import archive_extraction

        source = textwrap.dedent(source).strip('\n') + '\n'
        issues = []
        archive_extraction.analyze(source.splitlines(), issues, 'archive.rb')
        self.assertEqual(tuple(row[1] for row in issues), expected,
                         {'source': source, 'findings': issues})
        return issues

    def check_entry(self, body, expected):
        body = textwrap.indent(textwrap.dedent(body).strip('\n'), '    ')
        source = ('Zip::File.open("input.zip") do |zip|\n'
                  '  zip.each do |entry|\n' + body + '\n  end\nend\n')
        return self.check_source(source, tuple(line + 2 for line in expected))

    def test_identity_helper_names_do_not_change_security(self):
        for name in ('safe_destination', 'validate_archive_entry', 'relay'):
            with self.subTest(name=name):
                self.check_source(f'''
                    def {name}(value)
                      value
                    end
                    Zip::File.open("input.zip") do |zip|
                      zip.each do |entry|
                        destination = File.join("/srv/out", entry.name)
                        destination = {name}(destination)
                        entry.extract(destination)
                      end
                    end
                ''', (8,))

    def test_literal_overwrite_and_path_construction_are_clean(self):
        self.check_entry('''
            destination = entry.name
            destination = "/srv/out/fixed.txt"
            File.write(destination, "fixed data")
        ''', ())
        self.check_entry('destination = File.join("/srv/out", entry.name)', ())

    def test_unrelated_guard_and_nonterminating_rejection_do_not_sanitize(self):
        self.check_entry('''
            audit = File.expand_path("/srv/out/fixed.txt")
            raise "blocked" unless audit.start_with?("/srv/out/")
            destination = File.join("/srv/out", entry.name)
            entry.extract(destination)
        ''', (4,))
        self.check_entry('''
            destination = File.expand_path(entry.name, "/srv/out")
            unless destination.start_with?("/srv/out/")
              warn "outside"
            end
            File.write(destination, "fixed data")
        ''', (5,))

    def test_normalization_and_sibling_prefix_are_insufficient(self):
        self.check_entry('''
            destination = File.expand_path(entry.name, "/srv/out")
            File.write(destination, "fixed data")
        ''', (2,))
        self.check_entry('''
            base = File.expand_path("/srv/out")
            destination = File.expand_path(entry.name, base)
            raise "outside" unless destination.start_with?(base)
            File.write(destination, "fixed data")
        ''', (4,))

    def test_literal_prefix_requires_an_absolute_separator_boundary(self):
        for prefix, expected in (('/srv/unpack/', ()), ('/srv/unpack', (3,)),
                                 ('srv/unpack/', (3,))):
            with self.subTest(prefix=prefix):
                self.check_entry(f'''
                    output = File.expand_path(entry.name, "/srv/unpack")
                    raise "bad" unless output.start_with?("{prefix}")
                    entry.extract(output)
                ''', expected)

    def test_separator_guard_protects_the_exact_canonical_value(self):
        self.check_entry('''
            base = File.expand_path("/srv/out")
            destination = File.expand_path(entry.name, base)
            raise "outside" unless destination.start_with?(base + File::SEPARATOR)
            File.write(destination, "fixed data")
        ''', ())
        self.check_entry('''
            base = File.expand_path("/srv/out")
            destination = entry.name
            raise "outside" unless destination.start_with?(base + File::SEPARATOR)
            File.write(destination, "fixed data")
        ''', (4,))
        self.check_entry('''
            base = File.expand_path("/srv/out")
            destination = File.expand_path(entry.name, base)
            raise "outside" unless destination.start_with?(base + File::SEPARATOR)
            File.write(entry.name, "fixed data")
        ''', (4,))

    def test_guard_order_reassignment_and_concatenation(self):
        self.check_entry('''
            base = File.expand_path("/srv/out")
            destination = File.expand_path(entry.name, base)
            File.write(destination, "fixed data")
            raise "outside" unless destination.start_with?(base + File::SEPARATOR)
        ''', (3,))
        for replacement in ('entry.name', 'destination + entry.name'):
            with self.subTest(replacement=replacement):
                self.check_entry(f'''
                    base = File.expand_path("/srv/out")
                    destination = File.expand_path(entry.name, base)
                    raise "outside" unless destination.start_with?(base + File::SEPARATOR)
                    destination = {replacement}
                    File.write(destination, "fixed data")
                ''', (5,))

    def test_real_selected_validator_and_helper_sink(self):
        self.check_source('''
            def validated(root, name)
              base = File.expand_path(root)
              output = File.expand_path(name, base)
              raise "blocked" unless output.start_with?(base + File::SEPARATOR)
              output
            end
            def save(output)
              File.binwrite(output, "data")
            end
            Zip::File.open("input.zip").each do |entry|
              save(validated("/srv/out", entry.name))
            end
        ''', ())
        self.check_source('''
            def save(output)
              File.binwrite(output, "data")
            end
            Zip::File.open("input.zip").each do |entry|
              save(entry.name)
            end
        ''', (2,))

    def test_untrusted_root_cannot_validate_an_entry_path(self):
        for root in ('entry.name', 'params[:root]'):
            with self.subTest(root=root):
                self.check_entry(f'''
                    base = File.expand_path({root})
                    destination = File.expand_path(entry.name, base)
                    raise "outside" unless destination.start_with?(base + File::SEPARATOR)
                    File.write(destination, "fixed data")
                ''', (4,))

    def test_entry_identity_flows_through_helpers_and_constant_aliases(self):
        self.check_source('''
            ArchiveZip = Zip::File
            def relay(value)
              value
            end
            ArchiveZip.open("input.zip") do |zip|
              relay(zip).each do |item|
                File.write(relay(item).name, "data")
              end
            end
        ''', (7,))

    def test_entry_names_do_not_escape_their_scope_or_trust_lookalikes(self):
        self.check_source('''
            def inspect_archive
              Zip::File.open("input.zip").each do |entry|
                name = entry.name
              end
            end
            def unrelated(name)
              File.write(name, "data")
            end
            text = 'Zip::File.open("input.zip"); File.write(entry.name, "data")'
        ''', ())
        self.check_source('''
            module Local
              module Zip
                class File
                  def self.open(path)
                    ["fixed"]
                  end
                end
              end
              Zip::File.open("input.zip") do |zip|
                zip.each do |entry|
                  ::File.write(entry.name, "data")
                end
              end
            end
        ''', ())

    def test_tar_reader_and_zip_stream_have_entry_contracts(self):
        self.check_source('''
            Gem::Package::TarReader.new(io) do |tar|
              tar.each_entry do |entry|
                File.binwrite(entry.full_name, entry.read)
              end
            end
        ''', (3,))
        self.check_source('''
            Zip::InputStream.open("input.zip") do |stream|
              while (entry = stream.get_next_entry)
                File.binwrite(entry.name, stream.read)
              end
            end
        ''', (3,))

    def test_literal_overwrite_is_only_definite_on_all_paths(self):
        self.check_entry('''
            destination = entry.name
            if condition
              destination = "/srv/out/fixed.txt"
            end
            File.write(destination, "data")
        ''', (5,))
        self.check_entry('''
            destination = entry.name
            if condition
              destination = "/srv/out/fixed.txt"
            else
              destination = "/srv/out/other.txt"
            end
            File.write(destination, "data")
        ''', ())

    def test_mutating_a_validated_alias_invalidates_the_write(self):
        self.check_entry('''
            base = File.expand_path("/srv/out")
            destination = File.expand_path(entry.name, base)
            raise "outside" unless destination.start_with?(base + File::SEPARATOR)
            other = destination
            other.replace(entry.name)
            File.write(destination, "data")
        ''', (6,))

    def test_modern_rubyzip_bounds_the_entry_but_not_the_caller_root(self):
        self.check_entry('entry.extract(entry.name, destination_directory: "/srv/out")', ())
        self.check_entry('entry.extract', ())
        self.check_entry('zip.extract(entry.name)', ())
        for root in ('entry.name', 'params[:root]'):
            with self.subTest(root=root):
                self.check_entry(f'entry.extract("fixed.txt", destination_directory: {root})', (1,))
        self.check_entry('zip.extract(entry.name, entry.name)', (1,))

    def test_path_arguments_are_separate_from_data_and_copy_sources(self):
        self.check_entry('File.write("/srv/out/fixed.txt", entry.name)', ())
        self.check_entry('FileUtils.cp(entry.name, "/srv/out/fixed.txt")', ())
        self.check_entry('FileUtils.cp("fixed.txt", entry.name)', (1,))

    def test_validated_parent_is_only_mkdir_p_preparation(self):
        for operation, expected in (
                ('FileUtils.mkdir_p(File.dirname(destination))', ()),
                ('File.write(File.dirname(destination), "data")', (4,)),
                ('FileUtils.cp("fixed.txt", File.dirname(destination))', (4,)),
                ('FileUtils.mkdir_p(File.dirname(destination + entry.name))', (4,)),
                ('FileUtils.mkdir_p(File.dirname(File.dirname(destination)))', (4,)),
                ('FileUtils.mkdir_p(builder.dirname(destination))', (4,))):
            with self.subTest(operation=operation):
                self.check_entry(f'''
                    base = File.expand_path("/srv/out")
                    destination = File.expand_path(entry.name, base)
                    raise "outside" unless destination.start_with?(base + File::SEPARATOR)
                    {operation}
                ''', expected)

    def test_parent_permission_does_not_survive_transformation_or_wrong_guard(self):
        self.check_entry('''
            base = File.expand_path("/srv/out")
            destination = File.expand_path(entry.name, base)
            raise "outside" unless destination.start_with?(base + File::SEPARATOR)
            parent = File.dirname(destination)
            parent = parent + entry.name
            FileUtils.mkdir_p(parent)
        ''', (6,))
        self.check_entry('''
            base = File.expand_path("/srv/out")
            audit = File.expand_path("fixed.txt", base)
            destination = File.expand_path(entry.name, base)
            raise "outside" unless audit.start_with?(base + File::SEPARATOR)
            FileUtils.mkdir_p(File.dirname(destination))
        ''', (5,))

    def test_suppression_belongs_to_the_actual_sink(self):
        self.check_entry('''
            destination = entry.name # ubs:ignore[ruby.archive-extraction.path]
            File.write(destination, "data")
        ''', (2,))
        self.check_entry('File.write(entry.name, "data") # ubs:ignore[ruby.archive-extraction.path]', ())
        self.check_entry('File.write(entry.name, "data") # ubs:ignore[unrelated.rule]', (1,))

    def test_witness_points_from_entry_name_to_actual_sink(self):
        rows = self.check_entry('''
            destination = entry.name
            File.write(destination, "data")
        ''', (2,))
        path = rows[0][4]['taint_path']
        self.assertEqual((path[0]['kind'], path[0]['line']), ('source', 3))
        self.assertEqual((path[-1]['kind'], path[-1]['line']), ('sink', 4))
        self.assertEqual(rows[0][4]['source_count'], 1)

    def test_incomplete_archive_analysis_keeps_independent_findings(self):
        from ubs_core.ruby_detectors import archive_extraction

        source = '''Zip::File.open("input.zip").each do |entry|
  File.write(entry.name, "data")
end
Zip::File.open_buffer(bytes).each do |entry|
  File.write(entry.name, "data")
end'''
        findings = archive_extraction.flow_findings(source.splitlines(), 'archive.rb')
        self.assertEqual(next(findings)[1], 2)
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            list(findings)

    def test_malformed_archive_blocks_are_incomplete(self):
        from ubs_core.ruby_detectors import archive_extraction

        with self.assertRaisesRegex(ValueError, 'incomplete'):
            archive_extraction.analyze(['Zip::File.open("input.zip") do |zip|'], [], 'archive.rb')


@unittest.skipUnless(os.environ.get('UBS_RUBY_TAINT_E2E') == '1',
                     'set UBS_RUBY_TAINT_E2E=1 for actual CLI scans')
class RubyArchivePublicTests(unittest.TestCase):
    """Public archive checks also run from exported source without .git."""

    def test_module_and_runner_json_sarif_keep_locations_and_partial_status(self):
        rule = 'ruby.archive-extraction.path'
        artifact = ROOT / 'test-suite/artifacts/ruby-archive-flow' / uuid.uuid4().hex[:12]
        artifact.mkdir(parents=True)
        unsafe = ('def safe_destination(value)\n  value\nend\n'
                  'Zip::File.open("input.zip").each do |entry|\n'
                  '  output = safe_destination(File.join("/srv/unpack", entry.name))\n'
                  '  File.binwrite(output, "data")\nend\n')
        clean = ('Zip::File.open("input.zip").each do |entry|\n'
                 '  root = File.expand_path("/srv/unpack")\n'
                 '  output = File.expand_path(entry.name, root)\n'
                 '  raise "outside" unless output.start_with?(root + File::SEPARATOR)\n'
                 '  File.binwrite(output, "data")\nend\n')
        cases = (('unsafe', unsafe, (6,), False), ('clean', clean, (), False),
                 ('partial', unsafe + 'Zip::File.open_buffer(bytes)\n', (6,), True))
        env = {**os.environ, 'UBS_NO_AUTO_UPDATE': '1', 'UBS_ENABLE_AUTO_UPDATE': '0',
               'UBS_NO_CACHE': '1', 'CI': '1', 'NO_COLOR': '1',
               'XDG_DATA_HOME': str(artifact / 'data'),
               'XDG_CONFIG_HOME': str(artifact / 'config'),
               'XDG_CACHE_HOME': str(artifact / 'cache'), 'PYTHONDONTWRITEBYTECODE': '1'}
        for label, source, expected, partial in cases:
            selected = artifact / (label + '.rb')
            selected.write_text(source, encoding='utf-8')
            for module in (True, False):
                for fmt in ('json', 'sarif'):
                    with self.subTest(case=label, module=module, format=fmt):
                        prefix = (('bash', str(ROOT / 'modules/ubs-ruby.sh'), '--no-bundler')
                                  if module else ('bash', str(ROOT / 'ubs'), '--only=ruby'))
                        command = (*prefix, '--ci', '--format=' + fmt, str(selected))
                        result = subprocess.run(command, cwd=artifact, env=env, text=True,
                                                capture_output=True, timeout=180)
                        output = artifact / f'{label}-{module}-{fmt}'
                        output.with_suffix('.stdout').write_text(result.stdout, encoding='utf-8')
                        output.with_suffix('.stderr').write_text(result.stderr, encoding='utf-8')
                        self.assertEqual(result.returncode, 2 if partial else int(bool(expected)),
                                         (command, result.stdout, result.stderr))
                        try:
                            payload = json.loads(result.stdout)
                        except json.JSONDecodeError as error:
                            self.fail(f'Invalid archive {fmt} output: {error}; stderr={result.stderr}')
                        if fmt == 'json':
                            self.assertEqual(payload['status'], 'partial' if partial else 'ok', payload)
                            rows = [row for row in payload['findings']
                                    if row['rule' if module else 'rule_id'] == rule]
                            self.assertEqual(tuple(row['line'] for row in rows), expected, payload)
                            count = payload['critical'] if module else payload['totals']['critical']
                            self.assertEqual(count, len(expected), payload)
                            for row in rows:
                                self.assertEqual(Path(row['path' if module else 'file']).name,
                                                 selected.name, row)
                                self.assertEqual(row['extras']['taint_path'][-1]['kind'], 'sink', row)
                        else:
                            rows = [row for run in payload['runs'] for row in run.get('results', [])
                                    if row['ruleId'] == rule]
                            sites = tuple(row['locations'][0]['physicalLocation']['region']['startLine']
                                          for row in rows)
                            self.assertEqual(sites, expected, payload)
                            invocations = [item for run in payload['runs']
                                           for item in run.get('invocations', [])]
                            if partial:
                                self.assertTrue(invocations, payload)
                                self.assertTrue(all(item['executionSuccessful'] is False
                                                    for item in invocations), payload)
                            else:
                                # Successful module SARIF need not contain an
                                # invocation; a reported failure is never OK.
                                self.assertTrue(all(item.get('executionSuccessful') is not False
                                                    for item in invocations), payload)
                        print('RUBY_ARCHIVE_PUBLIC', label, module, fmt, 'PASS', flush=True)


REDIRECT_HEADER = 'ruby.redirect.open'
# These expectations describe writes to the live response's Location entry.
# A local hash, a request header map, or a detached copy is not a response.
REDIRECT_HEADER_CASES = (
    Case('redirect_header_direct', REDIRECT_HEADER,
         'response.headers["Location"] = params[:next]', (1,)),
    Case('redirect_header_alias_assignment', REDIRECT_HEADER, '''
        output = response.headers
        output["Location"] = params[:next]''', (2,)),
    Case('redirect_response_alias_assignment', REDIRECT_HEADER, '''
        output = response
        output["Location"] = params[:next]''', (2,)),
    Case('redirect_header_alias_store', REDIRECT_HEADER, '''
        output = headers
        output.store("Location", params[:next])''', (2,)),
    Case('redirect_response_alias_set_header', REDIRECT_HEADER, '''
        output = response
        output.set_header("Location", params[:next])''', (2,)),
    Case('redirect_self_response_alias', REDIRECT_HEADER, '''
        output = self.response.headers
        output["Location"] = params[:next]''', (2,)),
    Case('redirect_response_alias_headers', REDIRECT_HEADER, '''
        output = response
        field_map = output.headers
        field_map["Location"] = params[:next]''', (3,)),
    Case('redirect_header_selected_sink_helper', REDIRECT_HEADER, '''
        def publish(output, target)
          output["Location"] = target
        end
        publish(response.headers, params[:next])''', (2,)),
    Case('redirect_header_selected_return_helper', REDIRECT_HEADER, '''
        def output_headers
          response.headers
        end
        output = output_headers
        output["Location"] = params[:next]''', (5,)),
    Case('redirect_header_bound_key', REDIRECT_HEADER, '''
        field = "Location"
        output = response.headers
        output[field] = params[:next]''', (3,)),
    Case('redirect_header_merge_location', REDIRECT_HEADER,
         'response.headers.merge!({"Location" => params[:next]})', (1,)),
    Case('redirect_header_implicit_mapping', REDIRECT_HEADER,
         'response.headers.update("Location" => params[:next])', (1,)),
    Case('redirect_header_keyword_mapping', REDIRECT_HEADER,
         'response.headers.update(Location: params[:next])', (1,)),
    Case('redirect_header_implicit_multiple_fields', REDIRECT_HEADER,
         'response.headers.update("Location" => params[:next], "X-Fixed" => "fixed")', (1,)),
    Case('redirect_header_implicit_later_overwrite', REDIRECT_HEADER,
         'response.headers.update("Location" => params[:next], "Location" => "/fixed")', ()),
    Case('redirect_header_literal_later_overwrite', REDIRECT_HEADER,
         'response.headers.update({"Location" => params[:next], "Location" => "/fixed"})', ()),
    Case('redirect_header_literal_later_unsafe_overwrite', REDIRECT_HEADER,
         'response.headers.update({"Location" => "/fixed", "Location" => params[:next]})', (1,)),
    Case('redirect_header_joined_key_assignment', REDIRECT_HEADER, '''
        field = "X-Name"
        if flag
          field = "Location"
        end
        output = response.headers
        output[field] = params[:next]''', (6,)),
    Case('redirect_header_joined_key_mapping', REDIRECT_HEADER, '''
        field = "X-Name"
        if flag
          field = "Location"
        end
        response.headers.update({field => params[:next]})''', (5,)),
    Case('redirect_header_possible_key_does_not_clear_location', REDIRECT_HEADER, '''
        field = "X-Name"
        if flag
          field = "Location"
        end
        response.headers.update({"Location" => params[:next], field => "/fixed"})''', (5,)),
    Case('redirect_header_update_selected_mapping', REDIRECT_HEADER, '''
        fields = {"Location" => params[:next], "X-Fixed" => "fixed"}
        output = response.headers
        output.update(fields)''', (3,)),
    Case('redirect_header_update_helper_mapping', REDIRECT_HEADER, '''
        def fields(target)
          {"Location" => target}
        end
        response.headers.update(fields(params[:next]))''', (4,)),
    Case('redirect_header_retained_receiver_alias', REDIRECT_HEADER, '''
        output = response.headers
        response = {}
        output["Location"] = params[:next]''', (3,)),
    Case('redirect_header_possible_response_receiver', REDIRECT_HEADER, '''
        output = {}
        if flag
          output = response.headers
        end
        output["Location"] = params[:next]''', (5,)),
    Case('redirect_header_literal_target', REDIRECT_HEADER, '''
        output = response.headers
        output["Location"] = "/home"''', ()),
    Case('redirect_header_target_overwrite', REDIRECT_HEADER, '''
        target = params[:next]
        target = "/home"
        output = response.headers
        output["Location"] = target''', ()),
    Case('redirect_header_guard_exact_value', REDIRECT_HEADER, '''
        target = params[:next]
        return unless target.start_with?("/") && !target.start_with?("//")
        output = response.headers
        output["Location"] = target''', ()),
    Case('redirect_header_guard_unrelated_value', REDIRECT_HEADER, '''
        target = params[:next]
        other = params[:other]
        return unless other.start_with?("/") && !other.start_with?("//")
        output = response.headers
        output["Location"] = target''', (5,)),
    Case('redirect_header_guard_single_slash', REDIRECT_HEADER, '''
        target = params[:next]
        return unless target.start_with?("/")
        output = response.headers
        output["Location"] = target''', (4,)),
    Case('redirect_header_helper_real_validation', REDIRECT_HEADER, '''
        def publish(output, target)
          return unless target.start_with?("/") && !target.start_with?("//")
          output["Location"] = target
        end
        publish(response.headers, params[:next])''', ()),
    Case('redirect_header_url_from', REDIRECT_HEADER, '''
        output = response.headers
        output["Location"] = url_from(params[:next])''', ()),
    Case('redirect_header_local_hash', REDIRECT_HEADER, '''
        headers = {}
        headers["Location"] = params[:next]''', ()),
    Case('redirect_response_local_hash', REDIRECT_HEADER, '''
        response = {}
        response["Location"] = params[:next]''', ()),
    Case('redirect_header_receiver_overwrite', REDIRECT_HEADER, '''
        output = response.headers
        output = {}
        output["Location"] = params[:next]''', ()),
    Case('redirect_header_request_receiver', REDIRECT_HEADER, '''
        output = request.headers
        output["Location"] = params[:next]''', ()),
    Case('redirect_header_local_receiver_helper', REDIRECT_HEADER, '''
        def publish(output, target)
          output["Location"] = target
        end
        publish({}, params[:next])''', ()),
    Case('redirect_header_shadowed_accessor', REDIRECT_HEADER, '''
        def response
          {}
        end
        response["Location"] = params[:next]''', ()),
    Case('redirect_header_detached_dup', REDIRECT_HEADER, '''
        output = response.headers.dup
        output["Location"] = params[:next]''', ()),
    Case('redirect_header_detached_clone', REDIRECT_HEADER, '''
        output = response.headers.clone
        output.store("Location", params[:next])''', ()),
    Case('redirect_header_nonmutating_merge', REDIRECT_HEADER,
         'output = response.headers.merge({"Location" => params[:next]})', ()),
    Case('redirect_header_other_field', REDIRECT_HEADER, '''
        output = response.headers
        output["X-Name"] = params[:name]''', ()),
    Case('redirect_header_source_suppression_keeps_flow', REDIRECT_HEADER, '''
        target = params[:next] # ubs:ignore ruby.redirect.open
        output = response.headers
        output["Location"] = target''', (3,)),
    Case('redirect_header_sink_suppression', REDIRECT_HEADER, '''
        output = response.headers
        output["Location"] = params[:next] # ubs:ignore ruby.redirect.open''', ()),
    Case('redirect_header_lexical_decoy', REDIRECT_HEADER,
         '''text = 'output = response.headers; output["Location"] = params[:next]' ''', ()),
)


class RubyOpenRedirectFlowTests(unittest.TestCase):
    def _lines(self, code: str) -> tuple[int, ...]:
        from ubs_core.ruby_detectors import open_redirect

        source = textwrap.dedent(code).strip('\n') + '\n'
        issues: list[tuple] = []
        open_redirect.analyze(source.splitlines(), issues, 'controller.rb')
        return tuple(line_no for _path, line_no, _col, _detail in issues)

    def test_response_header_identity_cases(self) -> None:
        for case in REDIRECT_HEADER_CASES:
            with self.subTest(case=case.name):
                self.assertEqual(self._lines(case.source), case.lines)

    def test_unresolved_response_mapping_reports_incomplete(self) -> None:
        cases = {
            'dynamic_key': 'response.headers[params[:field]] = params[:next]',
            'built_mapping': '''
                fields = {}
                fields["Location"] = params[:next]
                response.headers.update(fields)''',
            'unrelated_mutation': '''
                fields = {"Location" => params[:next]}
                fields["X-Name"] = "fixed"
                response.headers.update(fields)''',
            'unrelated_delete': '''
                fields = {"Location" => params[:next], "X-Name" => "fixed"}
                fields.delete("X-Name")
                response.headers.update(fields)''',
            'mutated_detached_map': '''
                fields = response.headers.dup
                fields["Location"] = params[:next]
                response.headers.update(fields)''',
            'unsupported_multi_hash_signature': '''
                response.headers.update({"Location" => params[:next]}, {"Location" => "/fixed"})''',
            'dynamic_map_key': 'response.headers.update({params[:field] => params[:next]})',
            'computed_map_key': 'response.headers.update({"Location".downcase => params[:next]})',
            'unknown_map_alternative': '''
                fields = {"X-Name" => "fixed"}
                if flag
                  fields = external_fields(params[:next])
                end
                response.headers.update(fields)''',
            'opaque_map_alternative_without_arguments': '''
                unused = params[:unused]
                fields = {"X-Name" => "fixed"}
                if flag
                  fields = external_fields()
                end
                response.headers.update(fields)''',
            'mixed_case_insertion_order': '''
                fields = {"Location" => "/first", "location" => params[:next], "Location" => "/last"}
                response.headers.update(fields)''',
            'symbol_and_string_insertion_order': '''
                fields = {"Location" => "/first", :Location => params[:next], "Location" => "/last"}
                response.headers.update(fields)''',
        }
        for name, source in cases.items():
            with self.subTest(case=name):
                with self.assertRaisesRegex(ValueError, 'incomplete'):
                    self._lines(source)

    def test_literal_overwrite_clears_redirect_taint(self) -> None:
        self.assertEqual(
            self._lines('''
                class RedirectController
                  def show
                    target = params[:return_url]
                    target = "/dashboard"
                    redirect_to target
                  end
                end
            '''),
            (),
        )

    def test_safe_named_identity_helper_does_not_sanitize_redirect(self) -> None:
        self.assertEqual(
            self._lines('''
                class RedirectController
                  def safe_redirect_url(raw)
                    raw
                  end
                  def show
                    redirect_to safe_redirect_url(params[:return_url])
                  end
                end
            '''),
            (6,),
        )

    def test_shadowed_url_from_helper_does_not_sanitize_redirect(self) -> None:
        self.assertEqual(
            self._lines('''
                class RedirectController
                  def url_from(raw)
                    raw
                  end
                  def show
                    redirect_to url_from(params[:return_url])
                  end
                end
            '''),
            (6,),
        )

    def test_single_slash_guard_without_double_slash_rejection_remains_unsafe(self) -> None:
        self.assertEqual(
            self._lines('''
                class RedirectController
                  def show
                    target = params[:return_url]
                    return unless target.start_with?("/")
                    redirect_to target
                  end
                end
            '''),
            (5,),
        )

    def test_local_path_and_allowlisted_host_helper_sanitizes_redirect(self) -> None:
        self.assertEqual(
            self._lines('''
                class RedirectController
                  ALLOWED_REDIRECT_HOSTS = %w[app.example.com accounts.example.com].freeze
                  def safe_redirect_url(raw)
                    return raw if raw.to_s.start_with?("/") && !raw.to_s.start_with?("//")
                    uri = URI.parse(raw.to_s)
                    unless uri.scheme == "https" && ALLOWED_REDIRECT_HOSTS.include?(uri.host)
                      raise ArgumentError, "blocked redirect"
                    end
                    uri.to_s
                  end
                  def show
                    redirect_to safe_redirect_url(params[:return_url])
                  end
                end
            '''),
            (),
        )

    def test_rails_url_from_and_allow_other_host_false_suppress_redirect(self) -> None:
        self.assertEqual(
            self._lines('''
                class RedirectController
                  def show
                    target = url_from(params[:return_url]) || "/home"
                    response.headers["Location"] = target
                    redirect_to params[:next], allow_other_host: false
                  end
                end
            '''),
            (),
        )


if __name__ == '__main__':
    unittest.main()

