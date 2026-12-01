#!/usr/bin/env node
const fs = require("fs/promises");
const path = require("path");
let ts;
try {
  ts = require("typescript");
} catch (err) {
  ts = null;
}
// The `typescript` package can resolve to a module that is not the 5.x
// compiler API: typescript@7 (the native-tsc wrapper) exposes only a CLI
// shim at its main entry, so `require('typescript')` succeeds yet lacks
// ScriptKind/createSourceFile and the analyzer would crash mid-file
// (observed with Bun's auto-install resolving typescript@7.0.2). Validate
// the API surface and fall back to the text heuristic instead of crashing.
if (
  ts &&
  (typeof ts.createSourceFile !== "function" ||
    typeof ts.createProgram !== "function" ||
    !ts.ScriptKind ||
    !ts.SyntaxKind ||
    typeof ts.forEachChild !== "function")
) {
  ts = null;
}

// GH #75: the calling module owns the effective exclusion set (module defaults,
// --exclude, and the .ubsignore patterns the meta-runner forwards as --exclude).
// Accept it here as a comma-separated list so excluded trees cannot contribute
// findings that the rest of the scan already filtered out.
function parseArgs(argv) {
  const excludes = [];
  let target = null;
  let filesFrom = null;
  let jsonl = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith("--files-from=")) {
      filesFrom = arg.slice("--files-from=".length);
      continue;
    }
    if (arg === "--jsonl") {
      jsonl = true;
      continue;
    }
    if (arg === "--exclude") {
      if (i + 1 < argv.length) excludes.push(argv[++i]);
      continue;
    }
    if (arg.startsWith("--exclude=")) {
      excludes.push(arg.slice("--exclude=".length));
      continue;
    }
    if (arg.startsWith("--")) continue;
    if (target === null) target = arg;
  }
  return { target, excludes, filesFrom, jsonl };
}

function globToRegExp(glob) {
  let source = "";
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i];
    if (ch === "*") {
      if (glob[i + 1] === "*") {
        source += ".*";
        i++;
        if (glob[i + 1] === "/") i++;
      } else {
        source += "[^/]*";
      }
    } else if (ch === "?") {
      source += "[^/]";
    } else {
      source += ch.replace(/[.+^${}()|[\]\\]/g, "\\$&");
    }
  }
  return new RegExp(`^${source}$`);
}

const { target: cliTarget, excludes: cliExcludes, filesFrom, jsonl } = parseArgs(process.argv.slice(2));
const projectDir = path.resolve(cliTarget || process.cwd());
const SKIP_DIRS = new Set([
  ".git",
  ".hg",
  ".svn",
  "node_modules",
  "dist",
  "build",
  ".next",
  ".nuxt",
  ".turbo",
  ".expo",
]);
const SKIP_PATTERNS = [];
for (const spec of cliExcludes) {
  for (const rawEntry of spec.split(",")) {
    const entry = rawEntry.trim().replace(/^\.\//, "").replace(/\/+$/, "");
    if (!entry) continue;
    if (/[*?[\]]/.test(entry) || entry.includes("/")) {
      SKIP_PATTERNS.push(globToRegExp(entry));
    } else {
      SKIP_DIRS.add(entry);
    }
  }
}
const EXTENSIONS = new Set([".ts", ".tsx", ".mts", ".cts"]);

function isExcluded(fullPath, name) {
  if (SKIP_DIRS.has(name)) return true;
  if (SKIP_PATTERNS.length === 0) return false;
  const rel = path.relative(projectDir, fullPath).split(path.sep).join("/");
  if (!rel || rel.startsWith("..")) return false;
  return SKIP_PATTERNS.some((re) => re.test(rel) || re.test(name));
}

async function selectedFiles(manifest) {
  // The module has already resolved entries relative to its selection root.
  // Its NUL framing preserves newlines and tabs in paths. Reject undecodable
  // bytes rather than scanning a different path containing a replacement char.
  const { TextDecoder } = require("util");
  const entries = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true })
    .decode(await fs.readFile(manifest)).split("\0");
  const selected = new Set();
  for (const entry of entries) {
    if (!entry || !EXTENSIONS.has(path.extname(entry).toLowerCase())) continue;
    const file = path.resolve(entry);
    if (file !== projectDir) {
      // Preserve directory and glob exclusions made by the standalone walk,
      // including matches on an ancestor of a manifest entry.
      const relative = path.relative(projectDir, file);
      if (!relative.startsWith(".." + path.sep) && !path.isAbsolute(relative)) {
        const parts = relative.split(path.sep);
        let candidate = projectDir;
        const excluded = parts.some((name, index) => {
          candidate = path.join(candidate, name);
          return isExcluded(candidate, name) || (index < parts.length - 1 && name.startsWith("."));
        });
        if (excluded) continue;
      }
    }
    selected.add(file);
  }
  return Array.from(selected);
}

async function collectFiles(target) {
  let stats;
  try {
    stats = await fs.stat(target);
  } catch (err) {
    console.warn(`[ubs-type-narrowing] Unable to access ${target}: ${err.message}`);
    return [];
  }

  if (stats.isFile()) {
    return EXTENSIONS.has(path.extname(target).toLowerCase()) ? [target] : [];
  }
  if (!stats.isDirectory()) {
    return [];
  }

  let entries;
  try {
    entries = await fs.readdir(target, { withFileTypes: true });
  } catch (err) {
    console.warn(`[ubs-type-narrowing] Skipping ${target}: ${err.message}`);
    return [];
  }

  let batches;
  try {
    batches = await Promise.all(
      entries.map(async (entry) => {
        if (entry.isSymbolicLink()) return [];
        const fullPath = path.join(target, entry.name);
        if (isExcluded(fullPath, entry.name)) return [];
        if (entry.isDirectory()) {
          if (entry.name.startsWith(".") && entry.name.length > 1) return [];
          return collectFiles(fullPath);
        }
        if (entry.isFile() && EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
          return [fullPath];
        }
        return [];
      }),
    );
  } catch (err) {
    console.warn(`[ubs-type-narrowing] Failed to enumerate ${target}: ${err.message}`);
    return [];
  }
  return batches.flat();
}

function formatLocation(file, sourceFile, pos) {
  const lc = sourceFile.getLineAndCharacterOfPosition(pos);
  return { path: file, line: lc.line + 1, col: lc.character + 1 };
}

async function analyzeFileWithTs(filePath) {
  const sourceText = await fs.readFile(filePath, "utf8");
  const scriptKind = filePath.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  const sourceFile = ts.createSourceFile(
    filePath,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
    scriptKind,
  );
  const results = [];
  const nextNavigationTerminators = new Map();
  const nextNavigationNamespaces = new Map();
  let checker;
  function symbolOf(identifier) {
    if (!checker) {
      // Binding needs only the parsed file. Keep library and dependency
      // loading out of the scan, including projects with custom tsconfig.
      const file = sourceFile.fileName;
      const host = {
        getSourceFile: name => name === file ? sourceFile : undefined,
        fileExists: name => name === file,
        readFile: name => name === file ? sourceText : undefined,
        getCanonicalFileName: name => name,
        getCurrentDirectory: () => "/",
        getDefaultLibFileName: () => "lib.d.ts",
        useCaseSensitiveFileNames: () => true,
        getNewLine: () => "\n",
        writeFile: () => {},
      };
      checker = ts.createProgram([file], {
        noLib: true, noResolve: true, types: [], target: ts.ScriptTarget.Latest,
      }, host).getTypeChecker();
    }
    return checker.getSymbolAtLocation(identifier);
  }

  function sameBinding(left, right) {
    return ts.isIdentifier(left) && left.text === right.text && symbolOf(left) === symbolOf(right);
  }
  const nextNavigationNoReturnExports = new Set([
    "redirect",
    "permanentRedirect",
    "notFound",
    "forbidden",
    "unauthorized",
  ]);

  function collectNoReturnImports() {
    for (const stmt of sourceFile.statements) {
      if (!ts.isImportDeclaration(stmt)) continue;
      if (!ts.isStringLiteral(stmt.moduleSpecifier)) continue;
      if (stmt.moduleSpecifier.text !== "next/navigation") continue;
      const clause = stmt.importClause;
      if (!clause || clause.isTypeOnly || !clause.namedBindings) continue;
      const bindings = clause.namedBindings;
      if (ts.isNamedImports(bindings)) {
        for (const specifier of bindings.elements) {
          const imported = specifier.propertyName
            ? specifier.propertyName.text
            : specifier.name.text;
          if (!specifier.isTypeOnly && nextNavigationNoReturnExports.has(imported)) {
            nextNavigationTerminators.set(specifier.name.text, specifier.name);
          }
        }
      } else if (ts.isNamespaceImport(bindings)) {
        nextNavigationNamespaces.set(bindings.name.text, bindings.name);
      }
    }
  }

  function extractGuardedIdentifier(expression) {
    if (ts.isBinaryExpression(expression)) {
      const op = expression.operatorToken.kind;
      if (op === ts.SyntaxKind.EqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsEqualsToken) {
        const left = ts.isIdentifier(expression.left) ? expression.left : null;
        const right = ts.isIdentifier(expression.right) ? expression.right : null;
        if (left && isNullish(expression.right)) return left;
        if (right && isNullish(expression.left)) return right;
        if (left && isUndefinedIdent(expression.right)) return left;
        if (right && isUndefinedIdent(expression.left)) return right;
      }
    }
    if (
      ts.isPrefixUnaryExpression(expression) &&
      expression.operator === ts.SyntaxKind.ExclamationToken
    ) {
      if (ts.isIdentifier(expression.operand)) {
        return expression.operand;
      }
      // Handle !x.prop (optional chain guard)
      if (
        ts.isPropertyAccessExpression(expression.operand) ||
        ts.isElementAccessExpression(expression.operand)
      ) {
        // For now, we only track simple identifiers, but we could expand this.
        // Returning null avoids false positives on complex expressions.
        return null;
      }
    }
    return null;
  }

  function isNullish(node) {
    return node.kind === ts.SyntaxKind.NullKeyword;
  }

  function isUndefinedIdent(node) {
    return ts.isIdentifier(node) && node.text === "undefined" && !symbolOf(node)?.declarations?.length;
  }

  function isKnownNoReturnCall(node) {
    if (!ts.isCallExpression(node)) return false;
    const callee = node.expression;
    if (ts.isIdentifier(callee)) {
      const imported = nextNavigationTerminators.get(callee.text);
      return !!imported && !!symbolOf(imported) && sameBinding(callee, imported);
    }
    if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
      const imported = nextNavigationNamespaces.get(callee.expression.text);
      return (
        !!imported && !!symbolOf(imported) && sameBinding(callee.expression, imported) &&
        nextNavigationNoReturnExports.has(callee.name.text)
      );
    }
    return false;
  }

  function blockHasExit(node, includeCalls = true) {
    if (ts.isReturnStatement(node) || ts.isThrowStatement(node)) return true;
    // `continue`/`break` end the current iteration or the enclosing
    // loop/switch, so the statements that follow in this block are only
    // reached when the guard did not fire (GH #76).
    if (ts.isContinueStatement(node) || ts.isBreakStatement(node)) return true;
    if (includeCalls && ts.isExpressionStatement(node) && isKnownNoReturnCall(node.expression)) return true;
    if (includeCalls && ts.isCallExpression(node) && isKnownNoReturnCall(node)) return true;
    if (ts.isBlock(node)) return node.statements.some(stmt => blockHasExit(stmt, includeCalls));
    if (ts.isIfStatement(node)) {
      return node.elseStatement
        ? blockHasExit(node.thenStatement, includeCalls) && blockHasExit(node.elseStatement, includeCalls)
        : false;
    }
    return false;
  }

  function findUsageAfter(statements, startIndex, identifier) {
    // Follow the paths reachable with a nullish guarded value. Unknown
    // predicates keep both branches, including strict tests that distinguish
    // null from undefined. Cache compound predicates shared by nested walks.
    const outcomes = new WeakMap();
    function truthWhenNullish(node) {
      if (outcomes.has(node)) return outcomes.get(node);
      let truth;
      if (sameBinding(node, identifier)) {
        truth = false;
      } else if (ts.isParenthesizedExpression(node)) {
        truth = truthWhenNullish(node.expression);
      } else if (ts.isPrefixUnaryExpression(node) &&
                 node.operator === ts.SyntaxKind.ExclamationToken) {
        const inner = truthWhenNullish(node.operand);
        if (inner !== undefined) truth = !inner;
      } else if (ts.isBinaryExpression(node)) {
        const { left, right, operatorToken } = node;
        const op = operatorToken.kind;
        if (op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.BarBarToken) {
          const lhs = truthWhenNullish(left);
          if (lhs !== undefined) {
            const skipRight = op === ts.SyntaxKind.AmpersandAmpersandToken ? !lhs : lhs;
            truth = skipRight ? lhs : truthWhenNullish(right);
          }
        } else if ((sameBinding(left, identifier) && isNullish(right)) ||
                   (sameBinding(right, identifier) && isNullish(left))) {
          if (op === ts.SyntaxKind.EqualsEqualsToken) truth = true;
          if (op === ts.SyntaxKind.ExclamationEqualsToken) truth = false;
        }
      }
      outcomes.set(node, truth);
      return truth;
    }

    for (let i = startIndex + 1; i < statements.length; i++) {
      const stmt = statements[i];
      let found = null;
      // Return true when this receiver chain skips the rest of its expression
      // on a nullish guarded value, including arguments and computed keys.
      const search = (node) => {
        if (found) return false;
        if (ts.isIfStatement(node) || ts.isConditionalExpression(node)) {
          const isIf = ts.isIfStatement(node);
          const condition = isIf ? node.expression : node.condition;
          search(condition);
          const truth = truthWhenNullish(condition);
          if (truth !== false) search(isIf ? node.thenStatement : node.whenTrue);
          const other = isIf ? node.elseStatement : node.whenFalse;
          if (truth !== true && other) search(other);
          return false;
        }
        if (ts.isBinaryExpression(node)) {
          const op = node.operatorToken.kind;
          if (op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.BarBarToken) {
            search(node.left);
            const truth = truthWhenNullish(node.left);
            if (op === ts.SyntaxKind.AmpersandAmpersandToken ? truth !== false : truth !== true) {
              search(node.right);
            }
            return false;
          }
        }
        const access = ts.isCallExpression(node) || ts.isPropertyAccessExpression(node) ||
          ts.isElementAccessExpression(node);
        if (access || ts.isNonNullExpression(node)) {
          const receiver = node.expression;
          if (access && sameBinding(receiver, identifier)) {
            if (node.questionDotToken) return true;
            found = receiver;
            return false;
          }
          if (search(receiver) && ts.isOptionalChain(node)) return true;
          ts.forEachChild(node, child => {
            if (child !== receiver) search(child);
          });
        } else {
          // Parentheses end an optional chain. Their enclosing call still
          // evaluates arguments even if the parenthesized value is undefined.
          ts.forEachChild(node, child => { search(child); });
        }
        return false;
      };
      // Each initializer runs before its binding is updated and before the
      // next declarator. A bare var redeclaration leaves the value intact.
      if (ts.isVariableStatement(stmt)) {
        for (const declaration of stmt.declarationList.declarations) {
          search(declaration);
          if (found) return found;
          if (declaration.initializer && sameBinding(declaration.name, identifier)) return null;
        }
      } else {
        search(stmt);
        if (found) return found;
      }
      // A simple assignment evaluates its RHS using the previous binding.
      if (statementAssigns(stmt, identifier)) return null;
      if (ts.isIfStatement(stmt)) {
        const truth = truthWhenNullish(stmt.expression);
        const arm = truth === true ? stmt.thenStatement : truth === false ? stmt.elseStatement : null;
        if (arm && blockHasExit(arm, false)) return null;
      }
    }
    return null;
  }

  function statementAssigns(stmt, identifier) {
    if (ts.isExpressionStatement(stmt) && ts.isBinaryExpression(stmt.expression)) {
      if (
        stmt.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        ts.isIdentifier(stmt.expression.left)
      ) {
        return sameBinding(stmt.expression.left, identifier);
      }
    }
    return false;
  }

  function blockAssigns(node, identifier) {
    if (statementAssigns(node, identifier)) return true;
    if (ts.isBlock(node)) {
      return node.statements.some((s) => blockAssigns(s, identifier));
    }
    if (ts.isIfStatement(node)) {
      return node.elseStatement
        ? blockAssigns(node.thenStatement, identifier) && blockAssigns(node.elseStatement, identifier)
        : false;
    }
    return false;
  }

  function visit(node) {
    if (ts.isBlock(node)) {
      const statements = node.statements;
      statements.forEach((stmt, idx) => {
        if (ts.isIfStatement(stmt)) {
          const guarded = extractGuardedIdentifier(stmt.expression);
          // If we have a guard, we expect the THEN block to EXIT if the guard was NEGATIVE (e.g. if (!x) return).
          // But extractGuardedIdentifier returns the identifier for both !x and x === null.
          // Wait, if the guard is `if (!x)`, then `x` is falsy in the THEN block.
          // So if the THEN block DOES NOT exit, then `x` remains falsy in the rest of the scope?
          // No, if `if (!x) return`, then `x` is truthy afterwards.
          // The logic below checks: if guarded && !else && !blockHasExit(then) -> warn if used.
          // This implies the guard was "if (x is bad) { log but don't exit }".
          // So if `if (!x) { log } x.foo()`, x might be null.
          // This logic seems correct for "guard clauses that fail to guard".

          if (guarded && !stmt.elseStatement && !blockHasExit(stmt.thenStatement)) {
            if (blockAssigns(stmt.thenStatement, guarded)) return;
            const usage = findUsageAfter(statements, idx, guarded);
            if (usage) {
              results.push({
                location: formatLocation(filePath, sourceFile, usage.getStart(sourceFile)),
                message: `Value '${guarded.text}' may still be null/undefined after guard`,
              });
            }
          }
        }
      });
    }
    ts.forEachChild(node, visit);
  }

  collectNoReturnImports();
  visit(sourceFile);
  return results;
}

// Mark line starts whose enclosing lexical context is known without a parser.
// A regex/division slash, template substitution or possible JSX tag needs
// expression context; leave the remaining lines to the original heuristic.
function guardCodeLines(lines, jsx) {
  const code = new Uint8Array(lines.length);
  let state = "";
  for (let line = 0; line < lines.length; line++) {
    const source = lines[line];
    if (/[\r\u2028\u2029]/.test(source)) return code;  // Additional ECMAScript line terminator.
    code[line] = state === "" ? 1 : 0;
    for (let i = 0; i < source.length; i++) {
      const ch = source[i];
      const next = source[i + 1];
      if (state === "/*") {
        if (ch === "*" && next === "/") {
          state = "";
          i++;
        }
      } else if (state) {
        if (ch === "\\") i++;
        else if (ch === state) state = "";
        else if (state === "\x60" && ch === "$" && next === "{") return code;
      } else if (ch === "/" && next === "/") {
        break;
      } else if (ch === "/" && next === "*") {
        state = "/*";
        i++;
      } else if (ch === "/" || (jsx && ch === "<")) {
        return code;
      } else if (ch === "'" || ch === '"' || ch === "\x60") {
        state = ch;
      }
    }
  }
  return code;
}

// Only empty guards and ordinary console logging have a known fallthrough.
// A project helper may throw or repair a captured variable before returning.
function loggingGuardEnd(lines, start, tail, plainConsole) {
  let braced = false;
  let started = false;
  for (let line = start; line < Math.min(lines.length, start + 25); line++) {
    // Hide delimiters inside complete strings and ignore trailing comments.
    // Templates, regexes, multiline strings and block comments are outside
    // this proof. Never infer scope from a brace in one of those constructs.
    let code = (line === start ? tail : lines[line])
      .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\/.*$/g, token =>
        token.startsWith("//") ? "" : "0").trim();
    if (!code) continue;
    if (/['"\x60/\\]/.test(code)) return null;
    if (!started) {
      started = true;
      braced = code.startsWith("{");
      if (braced) code = code.slice(1).trim();
    }
    const closes = braced && code.endsWith("}");
    if (closes) code = code.slice(0, -1).trim();
    if (/[{}]/.test(code)) return null;
    for (const statement of code.split(";").map(s => s.trim()).filter(Boolean)) {
      if (!plainConsole || !/^console\.(?:debug|info|log|warn|error|trace)\s*\(\s*[\d.,\s]*\)$/.test(statement)) {
        return null;
      }
    }
    if (closes || !braced) {
      return line;
    }
  }
  return null;
}

async function analyzeFileFallback(filePath) {
  const text = await fs.readFile(filePath, "utf8");
  const lines = text.split(/\r?\n/);
  const results = [];
  const nextNavigationImport =
    /from\s+['"]next\/navigation['"]/.test(text) ||
    /require\(\s*['"]next\/navigation['"]\s*\)/.test(text);
  const noReturnCall = /\b(?:redirect|permanentRedirect|notFound|forbidden|unauthorized)\s*\(/;
  // A binding declaration, assignment or escape of console (or one of its
  // methods) prevents treating a logging call as the ordinary built-in.
  let guardLines;
  const plainConsole = !/\bconsole\b(?!\s*\.\s*(?:debug|info|log|warn|error|trace)\s*\()/.test(text);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // Match both loose (==) and strict (===) equality to be consistent with AST analyzer
    const guard =
      line.match(/if\s*\(\s*!([A-Za-z_$][\w$]*)\b\s*\)/) ||
      line.match(/if\s*\(\s*([A-Za-z_$][\w$]*)\b\s*===?\s*(?:null|undefined)\b\s*\)/);
    if (!guard) continue;
    const name = guard[1];
    // GH #76: `continue`/`break` terminate the iteration or the enclosing
    // loop/switch, so they guard the following statements exactly like
    // `return`/`throw` do.
    const terminator = /return\b|throw\b|continue\b|break\b/;
    let exits = false;
    // A single-line guard puts its terminator on the guard line itself
    // (`if (!value) continue;`), after the closing parenthesis.
    const guardTail = line.slice(guard.index + guard[0].length);
    if (!guardLines) guardLines = guardCodeLines(lines, /\.tsx$/i.test(filePath));
    const bodyEnd = guardLines[i] && !line.slice(0, guard.index).trim()
      ? loggingGuardEnd(lines, i, guardTail, plainConsole) : null;
    if (bodyEnd !== null) {
      // Only override the old lookahead when the next statement evaluates a
      // direct dereference. A recheck, reassignment, optional chain or new
      // control-flow construct cannot be treated as that witness.
      let next = bodyEnd + 1;
      while (next < Math.min(lines.length, i + 25) && !lines[next].trim()) next++;
      const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const direct = new RegExp(
        "^\\s*(?:return\\s+|(?:const|let|var)\\s+[\\w$]+\\s*=\\s*|" +
        "(?:[\\w$]+\\.)*[\\w$]+\\s*\\(\\s*)?" + escaped + "(?:\\.|\\s*\\[)"
      );
      if (next < Math.min(lines.length, i + 25) && guardLines[next] && direct.test(lines[next])) {
        results.push({
          location: { path: filePath, line: next + 1, col: 1 },
          message: `Value '${name}' checked earlier but used without return (text heuristic)`,
        });
        continue;
      }
    }
    if (terminator.test(guardTail) || (nextNavigationImport && noReturnCall.test(guardTail))) {
      exits = true;
    }
    for (let j = i + 1; !exits && j < Math.min(lines.length, i + 6); j++) {
      if (terminator.test(lines[j]) || (nextNavigationImport && noReturnCall.test(lines[j]))) {
        exits = true;
        break;
      }
    }
    if (exits) continue;

    // Regex to find usage: word boundary + name + (dot or bracket)
    // e.g. name.prop or name['prop']
    const usageRegex = new RegExp(
      `\\b${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:\\.|\\s*\\[)`,
    );
    const assignmentRegex = new RegExp(`\\b${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*=`);

    for (let j = i + 1; j < Math.min(lines.length, i + 25); j++) {
      if (usageRegex.test(lines[j])) {
        results.push({
          location: { path: filePath, line: j + 1, col: 1 },
          message: `Value '${name}' checked earlier but used without return (text heuristic)`,
        });
        break;
      }
      if (assignmentRegex.test(lines[j])) break;
    }
  }
  return results;
}

async function main() {
  const files = filesFrom === null ? await collectFiles(projectDir) : await selectedFiles(filesFrom);
  for (const file of files) {
    try {
      const issues = ts ? await analyzeFileWithTs(file) : await analyzeFileFallback(file);
      for (const { location, message } of issues) {
        console.log(jsonl ? JSON.stringify({ ...location, message }) :
          `${location.path}:${location.line}:${location.col}\t${message}`);
      }
    } catch (err) {
      console.error(`[ubs-type-narrowing] Failed to analyze ${file}: ${err.message}`);
      process.exitCode = 1;
    }
  }
  if (!ts && !jsonl && files.length) {
    console.log("[ubs-type-narrowing] TypeScript compiler not detected");
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
