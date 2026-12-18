import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, extname, join, relative, resolve } from 'node:path';
import ts from 'typescript';

const SOURCE_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
]);

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'out',
  'coverage',
  '.worktrees',
  '.next',
  '.turbo',
  'tests',
  'test',
  '__tests__',
  '__mocks__',
]);

const ENTRY_CANDIDATES = [
  'src/index',
  'src/app',
  'src/server',
  'src/main',
  'index',
  'app',
  'server',
  'main',
];

export interface PackageImportRef {
  readonly packageName: string;
  readonly specifier: string;
  readonly filePath: string;
  readonly line: number;
}

export interface ModuleImportEdge {
  readonly fromFile: string;
  readonly toFile: string;
  readonly line: number;
}

export interface CallableSymbolNode {
  readonly id: string;
  readonly filePath: string;
  readonly symbolName: string;
  readonly startLine: number;
  readonly endLine: number;
  readonly isExported: boolean;
}

export interface CallEdge {
  readonly fromSymbolId: string;
  readonly toSymbolId: string;
  readonly line: number;
}

export interface PackageManifestInfo {
  readonly dependencies: ReadonlySet<string>;
  readonly devDependencies: ReadonlySet<string>;
  readonly transitiveDeps: ReadonlyMap<string, ReadonlySet<string>>;
}

export interface RepoCallGraph {
  readonly repoPath: string;
  readonly sourceFiles: readonly string[];
  readonly entryFiles: readonly string[];
  readonly entrySymbolIds: readonly string[];
  readonly moduleEdges: ReadonlyMap<string, readonly ModuleImportEdge[]>;
  readonly packageImports: ReadonlyMap<string, readonly PackageImportRef[]>;
  readonly symbolsById: ReadonlyMap<string, CallableSymbolNode>;
  readonly symbolsByFile: ReadonlyMap<string, readonly CallableSymbolNode[]>;
  readonly callEdges: ReadonlyMap<string, readonly CallEdge[]>;
  readonly manifest: PackageManifestInfo;
}

export function normalizeRelPath(repoPath: string, absPath: string): string {
  return relative(repoPath, absPath).replaceAll('\\', '/');
}

function isSourceCodeFile(fileName: string): boolean {
  if (fileName.endsWith('.d.ts') || fileName.endsWith('.d.mts') || fileName.endsWith('.d.cts')) {
    return false;
  }
  if (/\.(test|spec)\.[^.]+$/.test(fileName)) {
    return false;
  }
  return SOURCE_EXTENSIONS.has(extname(fileName));
}

export function collectSourceFiles(repoPath: string): string[] {
  const results: string[] = [];
  const walk = (dir: string): void => {
    const entries = readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) {
          walk(join(dir, entry.name));
        }
        continue;
      }
      if (entry.isFile() && isSourceCodeFile(entry.name)) {
        results.push(normalizeRelPath(repoPath, join(dir, entry.name)));
      }
    }
  };
  walk(repoPath);
  return results.sort((a, b) => a.localeCompare(b));
}

function loadCompilerOptions(repoPath: string): ts.CompilerOptions {
  const tsconfigPath = join(repoPath, 'tsconfig.json');
  if (existsSync(tsconfigPath)) {
    const readResult = ts.readConfigFile(tsconfigPath, ts.sys.readFile);
    if (!readResult.error) {
      const parsed = ts.parseJsonConfigFileContent(readResult.config, ts.sys, repoPath);
      return {
        ...parsed.options,
        allowJs: true,
        noEmit: true,
      };
    }
  }
  return {
    target: ts.ScriptTarget.ES2023,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    allowJs: true,
    checkJs: false,
    noEmit: true,
    skipLibCheck: true,
  };
}

function extractPkgNameFromLockKey(lockKey: string): string | undefined {
  const marker = 'node_modules/';
  const idx = lockKey.lastIndexOf(marker);
  if (idx === -1) {
    return undefined;
  }
  return lockKey.slice(idx + marker.length);
}

function readLockfileGraph(repoPath: string): Map<string, Set<string>> {
  const graph = new Map<string, Set<string>>();
  const lockPath = join(repoPath, 'package-lock.json');
  if (!existsSync(lockPath)) {
    return graph;
  }
  try {
    const raw = JSON.parse(readFileSync(lockPath, 'utf8')) as {
      packages?: Record<string, { dependencies?: Record<string, string>; optionalDependencies?: Record<string, string> }>;
    };
    for (const [key, pkg] of Object.entries(raw.packages ?? {})) {
      const parentName = extractPkgNameFromLockKey(key);
      if (!parentName) {
        continue;
      }
      const children = graph.get(parentName) ?? new Set<string>();
      for (const dep of Object.keys(pkg.dependencies ?? {})) {
        children.add(dep);
      }
      for (const dep of Object.keys(pkg.optionalDependencies ?? {})) {
        children.add(dep);
      }
      graph.set(parentName, children);
    }
  } catch {
    // Malformed lockfile is treated as empty transitive lock graph
  }
  return graph;
}

function readPackageManifest(repoPath: string): PackageManifestInfo {
  const pkgPath = join(repoPath, 'package.json');
  const dependencies = new Set<string>();
  const devDependencies = new Set<string>();
  if (existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
        optionalDependencies?: Record<string, string>;
      };
      for (const name of Object.keys(pkg.dependencies ?? {})) dependencies.add(name);
      for (const name of Object.keys(pkg.optionalDependencies ?? {})) dependencies.add(name);
      for (const name of Object.keys(pkg.devDependencies ?? {})) devDependencies.add(name);
    } catch {
      // Ignore invalid package.json
    }
  }
  return {
    dependencies,
    devDependencies,
    transitiveDeps: readLockfileGraph(repoPath),
  };
}

function collectExportTargets(value: unknown, out: string[]): void {
  if (typeof value === 'string') {
    out.push(value);
    return;
  }
  if (typeof value === 'object' && value !== null) {
    for (const nested of Object.values(value)) {
      collectExportTargets(nested, out);
    }
  }
}

function resolveCandidateToSource(
  candidate: string,
  sourceSet: ReadonlySet<string>,
): string | undefined {
  const cleaned = candidate.replace(/^\.\//, '').replaceAll('\\', '/');
  if (sourceSet.has(cleaned)) {
    return cleaned;
  }
  const remapped = cleaned.replace(/^(dist|build)\//, 'src/');
  const stem = remapped.replace(/\.(js|mjs|cjs|jsx|ts|tsx|mts|cts)$/, '');
  for (const ext of SOURCE_EXTENSIONS) {
    if (sourceSet.has(`${stem}${ext}`)) {
      return `${stem}${ext}`;
    }
  }
  return undefined;
}

function discoverEntryFiles(repoPath: string, sourceSet: ReadonlySet<string>): string[] {
  const entries = new Set<string>();
  const pkgPath = join(repoPath, 'package.json');
  const candidates: string[] = [];

  if (existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as Record<string, unknown>;
      collectExportTargets([pkg.main, pkg.module, pkg.exports, pkg.bin], candidates);
    } catch {
      // Ignore malformed package.json
    }
  }

  for (const base of ENTRY_CANDIDATES) {
    for (const ext of SOURCE_EXTENSIONS) {
      candidates.push(`${base}${ext}`);
    }
  }

  for (const candidate of candidates) {
    const resolved = resolveCandidateToSource(candidate, sourceSet);
    if (resolved !== undefined) {
      entries.add(resolved);
    }
  }
  return [...entries].sort((a, b) => a.localeCompare(b));
}

export function extractPackageName(specifier: string): string {
  if (specifier.startsWith('@')) {
    const parts = specifier.split('/');
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : specifier;
  }
  return specifier.split('/')[0] ?? specifier;
}

function resolveRelativeModule(
  specifier: string,
  containingAbsFile: string,
  repoPath: string,
  compilerOptions: ts.CompilerOptions,
  sourceSet: ReadonlySet<string>,
): string | undefined {
  const tsResolution = ts.resolveModuleName(
    specifier,
    containingAbsFile,
    compilerOptions,
    ts.sys,
  );
  const resolvedFile = tsResolution.resolvedModule?.resolvedFileName;
  if (resolvedFile && !resolvedFile.includes('node_modules')) {
    const rel = normalizeRelPath(repoPath, resolvedFile);
    if (sourceSet.has(rel)) {
      return rel;
    }
  }

  const baseAbs = resolve(dirname(containingAbsFile), specifier);
  const baseRel = normalizeRelPath(repoPath, baseAbs);
  const stem = baseRel.replace(/\.(js|mjs|cjs|jsx)$/, '');
  for (const ext of SOURCE_EXTENSIONS) {
    if (sourceSet.has(`${stem}${ext}`)) return `${stem}${ext}`;
    if (sourceSet.has(`${stem}/index${ext}`)) return `${stem}/index${ext}`;
  }
  return undefined;
}

function isRuntimeImport(node: ts.ImportDeclaration): boolean {
  const clause = node.importClause;
  if (!clause) {
    return true;
  }
  if (clause.isTypeOnly) {
    return false;
  }
  if (!clause.name && clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
    return clause.namedBindings.elements.some((el) => !el.isTypeOnly);
  }
  return true;
}

function extractSpecifierFromNode(node: ts.Node): string | undefined {
  if (ts.isImportDeclaration(node) && isRuntimeImport(node)) {
    return ts.isStringLiteral(node.moduleSpecifier) ? node.moduleSpecifier.text : undefined;
  }
  if (ts.isExportDeclaration(node) && !node.isTypeOnly && node.moduleSpecifier) {
    return ts.isStringLiteral(node.moduleSpecifier) ? node.moduleSpecifier.text : undefined;
  }
  if (ts.isCallExpression(node) && node.arguments.length >= 1) {
    const firstArg = node.arguments[0];
    const isRequire = ts.isIdentifier(node.expression) && node.expression.text === 'require';
    const isDynImport = node.expression.kind === ts.SyntaxKind.ImportKeyword;
    if ((isRequire || isDynImport) && firstArg && ts.isStringLiteral(firstArg)) {
      return firstArg.text;
    }
  }
  return undefined;
}

function getNodeLines(sf: ts.SourceFile, node: ts.Node): { start: number; end: number } {
  const start = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
  const end = sf.getLineAndCharacterOfPosition(node.getEnd()).line + 1;
  return { start, end };
}

function hasExportModifier(node: ts.Node): boolean {
  if (!ts.canHaveModifiers(node)) {
    return false;
  }
  const mods = ts.getModifiers(node);
  return mods?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword) ?? false;
}

function unwrapCallableInit(expr: ts.Expression): ts.Expression {
  if (ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr) || ts.isParenthesizedExpression(expr)) {
    return unwrapCallableInit(expr.expression);
  }
  return expr;
}

function extractCallableDescriptor(
  node: ts.Node,
  sf: ts.SourceFile,
): { name: string; targetNode: ts.Node; exported: boolean } | undefined {
  if (ts.isFunctionDeclaration(node) && node.body) {
    const name = node.name?.text ?? `<default-fn@${getNodeLines(sf, node).start}>`;
    return { name, targetNode: node, exported: hasExportModifier(node) };
  }
  if (ts.isMethodDeclaration(node) && node.body) {
    const className = ts.isClassDeclaration(node.parent) && node.parent.name ? `${node.parent.name.text}.` : '';
    const methodName = ts.isIdentifier(node.name) ? node.name.text : node.name.getText(sf);
    return { name: `${className}${methodName}`, targetNode: node, exported: hasExportModifier(node.parent) };
  }
  if (ts.isVariableStatement(node)) {
    const exported = hasExportModifier(node);
    for (const decl of node.declarationList.declarations) {
      if (ts.isIdentifier(decl.name) && decl.initializer) {
        const init = unwrapCallableInit(decl.initializer);
        if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
          return { name: decl.name.text, targetNode: init, exported };
        }
      }
    }
  }
  return undefined;
}

function collectFileCallables(
  sf: ts.SourceFile,
  relFile: string,
): {
  nodes: CallableSymbolNode[];
  astToSymbolId: Map<ts.Node, string>;
} {
  const totalLines = sf.getLineAndCharacterOfPosition(sf.getEnd()).line + 1;
  const moduleInit: CallableSymbolNode = {
    id: `${relFile}::<module-init>`,
    filePath: relFile,
    symbolName: '<module-init>',
    startLine: 1,
    endLine: totalLines,
    isExported: true,
  };
  const nodes: CallableSymbolNode[] = [moduleInit];
  const astToSymbolId = new Map<ts.Node, string>();

  const visit = (node: ts.Node): void => {
    const desc = extractCallableDescriptor(node, sf);
    if (desc) {
      const { start, end } = getNodeLines(sf, desc.targetNode);
      const id = `${relFile}::${desc.name}`;
      nodes.push({
        id,
        filePath: relFile,
        symbolName: desc.name,
        startLine: start,
        endLine: end,
        isExported: desc.exported,
      });
      astToSymbolId.set(desc.targetNode, id);
      astToSymbolId.set(node, id);
    }
    ts.forEachChild(node, visit);
  };
  ts.forEachChild(sf, visit);
  return { nodes, astToSymbolId };
}

function hasSymbolFlag(flags: ts.SymbolFlags, mask: ts.SymbolFlags): boolean {
  return (flags & mask) !== 0;
}

function resolveReferencedSymbolId(
  node: ts.Node,
  checker: ts.TypeChecker,
  declToSymbolId: ReadonlyMap<ts.Node, string>,
): string | undefined {
  let sym = checker.getSymbolAtLocation(node);
  if (!sym) {
    return undefined;
  }
  if (hasSymbolFlag(sym.flags, ts.SymbolFlags.Alias)) {
    sym = checker.getAliasedSymbol(sym);
  }
  for (const decl of sym.getDeclarations() ?? []) {
    const direct = declToSymbolId.get(decl);
    if (direct) return direct;
    if (ts.isVariableDeclaration(decl) && decl.initializer) {
      const unwrapped = unwrapCallableInit(decl.initializer);
      const viaInit = declToSymbolId.get(unwrapped);
      if (viaInit) return viaInit;
    }
  }
  return undefined;
}

function addEdge(
  edgeMap: Map<string, CallEdge[]>,
  fromSymbolId: string,
  toSymbolId: string,
  line: number,
): void {
  if (fromSymbolId === toSymbolId) {
    return;
  }
  const existing = edgeMap.get(fromSymbolId) ?? [];
  if (!existing.some((e) => e.toSymbolId === toSymbolId && e.line === line)) {
    existing.push({ fromSymbolId, toSymbolId, line });
    edgeMap.set(fromSymbolId, existing);
  }
}

function collectCallEdgesInFile(
  sf: ts.SourceFile,
  relFile: string,
  checker: ts.TypeChecker,
  declToSymbolId: ReadonlyMap<ts.Node, string>,
  edgeMap: Map<string, CallEdge[]>,
): void {
  const rootId = `${relFile}::<module-init>`;
  const visit = (node: ts.Node, currentScopeId: string): void => {
    const ownScopeId = declToSymbolId.get(node) ?? currentScopeId;
    if (ts.isIdentifier(node) && !ts.isImportSpecifier(node.parent)) {
      const targetId = resolveReferencedSymbolId(node, checker, declToSymbolId);
      if (targetId) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
        addEdge(edgeMap, ownScopeId, targetId, line);
      }
    }
    ts.forEachChild(node, (child) => visit(child, ownScopeId));
  };
  ts.forEachChild(sf, (child) => visit(child, rootId));
}

function processImportsForFile(
  sf: ts.SourceFile,
  relFile: string,
  repoPath: string,
  compilerOptions: ts.CompilerOptions,
  sourceSet: ReadonlySet<string>,
  moduleEdges: Map<string, ModuleImportEdge[]>,
  packageImports: Map<string, PackageImportRef[]>,
  callEdges: Map<string, CallEdge[]>,
): void {
  const visit = (node: ts.Node): void => {
    const spec = extractSpecifierFromNode(node);
    if (spec !== undefined) {
      const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
      if (spec.startsWith('.')) {
        const target = resolveRelativeModule(spec, sf.fileName, repoPath, compilerOptions, sourceSet);
        if (target) {
          const list = moduleEdges.get(relFile) ?? [];
          list.push({ fromFile: relFile, toFile: target, line });
          moduleEdges.set(relFile, list);
          addEdge(callEdges, `${relFile}::<module-init>`, `${target}::<module-init>`, line);
        }
      } else {
        const pkgName = extractPackageName(spec);
        const refs = packageImports.get(relFile) ?? [];
        refs.push({ packageName: pkgName, specifier: spec, filePath: relFile, line });
        packageImports.set(relFile, refs);
      }
    }
    ts.forEachChild(node, visit);
  };
  ts.forEachChild(sf, visit);
}

function indexProgramSymbols(
  program: ts.Program,
  absRepo: string,
  sourceFiles: readonly string[],
): {
  symbolsById: Map<string, CallableSymbolNode>;
  symbolsByFile: Map<string, CallableSymbolNode[]>;
  declToSymbolId: Map<ts.Node, string>;
} {
  const symbolsById = new Map<string, CallableSymbolNode>();
  const symbolsByFile = new Map<string, CallableSymbolNode[]>();
  const declToSymbolId = new Map<ts.Node, string>();

  for (const rel of sourceFiles) {
    const sf = program.getSourceFile(join(absRepo, rel));
    if (!sf) continue;
    const { nodes, astToSymbolId } = collectFileCallables(sf, rel);
    symbolsByFile.set(rel, nodes);
    for (const symNode of nodes) symbolsById.set(symNode.id, symNode);
    for (const [astNode, symId] of astToSymbolId) declToSymbolId.set(astNode, symId);
  }
  return { symbolsById, symbolsByFile, declToSymbolId };
}

/**
 * Builds a deterministic module import and symbol call graph for `repoPath` using the TS Compiler API.
 */
export function buildRepoCallGraph(repoPath: string): RepoCallGraph {
  const absRepo = resolve(repoPath);
  const sourceFiles = collectSourceFiles(absRepo);
  const sourceSet = new Set(sourceFiles);
  const compilerOptions = loadCompilerOptions(absRepo);
  const program = ts.createProgram(sourceFiles.map((rel) => join(absRepo, rel)), compilerOptions);
  const checker = program.getTypeChecker();

  const { symbolsById, symbolsByFile, declToSymbolId } = indexProgramSymbols(program, absRepo, sourceFiles);
  const moduleEdges = new Map<string, ModuleImportEdge[]>();
  const packageImports = new Map<string, PackageImportRef[]>();
  const callEdges = new Map<string, CallEdge[]>();

  for (const rel of sourceFiles) {
    const sf = program.getSourceFile(join(absRepo, rel));
    if (!sf) continue;
    processImportsForFile(sf, rel, absRepo, compilerOptions, sourceSet, moduleEdges, packageImports, callEdges);
    collectCallEdgesInFile(sf, rel, checker, declToSymbolId, callEdges);
  }

  const entryFiles = discoverEntryFiles(absRepo, sourceSet);
  const entrySymbolIds = entryFiles.flatMap((entry) =>
    (symbolsByFile.get(entry) ?? []).filter((s) => s.symbolName === '<module-init>' || s.isExported).map((s) => s.id),
  );

  return {
    repoPath: absRepo, sourceFiles, entryFiles, entrySymbolIds,
    moduleEdges, packageImports, symbolsById, symbolsByFile, callEdges,
    manifest: readPackageManifest(absRepo),
  };
}
