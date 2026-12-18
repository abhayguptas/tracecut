import type {
  CallGraphNode,
  ReachabilityResult,
  SecurityAlert,
} from '../types.js';
import {
  buildRepoCallGraph,
  type PackageImportRef,
  type RepoCallGraph,
} from './graphBuilder.js';

export { buildRepoCallGraph } from './graphBuilder.js';

function findModulePathToPackage(
  graph: RepoCallGraph,
  targetPackage: string,
): { fileChain: string[]; importRef: PackageImportRef; npmChain: string[] } | undefined {
  const queue: string[][] = graph.entryFiles.map((entry) => [entry]);
  const visited = new Set<string>(graph.entryFiles);

  while (queue.length > 0) {
    const chain = queue.shift()!;
    const currentFile = chain[chain.length - 1]!;
    const pkgRefs = graph.packageImports.get(currentFile) ?? [];

    for (const ref of pkgRefs) {
      if (ref.packageName === targetPackage) {
        return { fileChain: chain, importRef: ref, npmChain: [targetPackage] };
      }
      const transitive = findNpmDependencyChain(graph, ref.packageName, targetPackage);
      if (transitive) {
        return { fileChain: chain, importRef: ref, npmChain: transitive };
      }
    }

    for (const edge of graph.moduleEdges.get(currentFile) ?? []) {
      if (!visited.has(edge.toFile)) {
        visited.add(edge.toFile);
        queue.push([...chain, edge.toFile]);
      }
    }
  }
  return undefined;
}

function findNpmDependencyChain(
  graph: RepoCallGraph,
  startPkg: string,
  targetPkg: string,
): string[] | undefined {
  const queue: string[][] = [[startPkg]];
  const visited = new Set<string>([startPkg]);

  while (queue.length > 0) {
    const chain = queue.shift()!;
    const current = chain[chain.length - 1]!;
    for (const child of graph.manifest.transitiveDeps.get(current) ?? []) {
      if (child === targetPkg) {
        return [...chain, child];
      }
      if (!visited.has(child)) {
        visited.add(child);
        queue.push([...chain, child]);
      }
    }
  }
  return undefined;
}

function findAllFilesImportingPackage(
  graph: RepoCallGraph,
  targetPackage: string,
): string[] {
  const files: string[] = [];
  for (const [filePath, refs] of graph.packageImports.entries()) {
    if (refs.some((r) => r.packageName === targetPackage)) {
      files.push(filePath);
    }
  }
  return files.sort((a, b) => a.localeCompare(b));
}

function buildNpmUnreachableReason(
  graph: RepoCallGraph,
  pkgName: string,
): string {
  const deadCodeFiles = findAllFilesImportingPackage(graph, pkgName);
  if (deadCodeFiles.length > 0) {
    return `Package "${pkgName}" is only imported in unreachable dead code (${deadCodeFiles.join(', ')}) and not reachable from any entry point.`;
  }
  const isDevOnly =
    graph.manifest.devDependencies.has(pkgName) && !graph.manifest.dependencies.has(pkgName);
  if (isDevOnly) {
    return `Package "${pkgName}" is declared only in devDependencies and never imported by reachable application code.`;
  }
  return `Package "${pkgName}" is not imported directly or transitively by any reachable application code.`;
}

function makeUnreachableResult(
  alertId: string,
  confidence: ReachabilityResult['confidence'],
  reason: string,
  analyzedFilesCount: number,
  analyzedAt: string,
): ReachabilityResult {
  return {
    alertId,
    reachable: false,
    confidence,
    reason,
    entrypoints: [],
    callChain: [],
    proofPath: [],
    analyzedFilesCount,
    analyzedAt,
  };
}

function buildNpmReachabilityResult(
  alert: SecurityAlert,
  graph: RepoCallGraph,
  analyzedAt: string,
): ReachabilityResult {
  const pkgName = alert.packageName;
  if (!pkgName) {
    return makeUnreachableResult(alert.id, 'unknown', 'npm alert is missing packageName metadata.', graph.sourceFiles.length, analyzedAt);
  }

  const match = findModulePathToPackage(graph, pkgName);
  if (!match) {
    return makeUnreachableResult(alert.id, 'deterministic', buildNpmUnreachableReason(graph, pkgName), graph.sourceFiles.length, analyzedAt);
  }

  const entryFile = match.fileChain[0]!;
  const callChain: CallGraphNode[] = match.fileChain.map((filePath, idx) => ({
    filePath,
    symbolName: idx === match.fileChain.length - 1 ? `import(${match.importRef.specifier})` : '<module-init>',
    line: idx === match.fileChain.length - 1 ? match.importRef.line : 1,
  }));
  const proofPath = [
    ...match.fileChain,
    `pkg:${match.importRef.specifier} (line ${match.importRef.line})`,
    ...match.npmChain.slice(1).map((dep) => `dep:${dep}`),
  ];

  return {
    alertId: alert.id,
    reachable: true,
    confidence: 'deterministic',
    reason: `Package "${pkgName}" is reachable from entry point "${entryFile}" via ${proofPath.join(' -> ')}.`,
    entrypoints: [{ filePath: entryFile, symbolName: '<module-init>', line: 1 }],
    callChain,
    proofPath,
    analyzedFilesCount: graph.sourceFiles.length,
    analyzedAt,
  };
}

function findEnclosingSymbolId(
  graph: RepoCallGraph,
  relFile: string,
  line: number,
): string | undefined {
  const fileSymbols = graph.symbolsByFile.get(relFile);
  if (!fileSymbols || fileSymbols.length === 0) {
    return undefined;
  }
  const matching = fileSymbols
    .filter((s) => s.symbolName !== '<module-init>' && line >= s.startLine && line <= s.endLine)
    .sort((a, b) => (a.endLine - a.startLine) - (b.endLine - b.startLine));

  return matching[0]?.id ?? `${relFile}::<module-init>`;
}

function findSymbolCallPath(
  graph: RepoCallGraph,
  targetSymbolId: string,
): string[] | undefined {
  const queue: string[][] = graph.entrySymbolIds.map((id) => [id]);
  const visited = new Set<string>(graph.entrySymbolIds);

  while (queue.length > 0) {
    const chain = queue.shift()!;
    const currentId = chain[chain.length - 1]!;
    if (currentId === targetSymbolId) {
      return chain;
    }
    for (const edge of graph.callEdges.get(currentId) ?? []) {
      if (!visited.has(edge.toSymbolId)) {
        visited.add(edge.toSymbolId);
        queue.push([...chain, edge.toSymbolId]);
      }
    }
  }
  return undefined;
}

function buildSonarReachabilityResult(
  alert: SecurityAlert,
  graph: RepoCallGraph,
  analyzedAt: string,
): ReachabilityResult {
  const relFile = alert.filePath?.replace(/^\.\//, '').replaceAll('\\', '/');
  const line = alert.line ?? 0;

  if (!relFile || !graph.symbolsByFile.has(relFile)) {
    return makeUnreachableResult(alert.id, 'deterministic', `Flagged file "${relFile ?? 'unknown'}" is not part of reachable application source files.`, graph.sourceFiles.length, analyzedAt);
  }

  const targetSymbolId = findEnclosingSymbolId(graph, relFile, line > 0 ? line : 1);
  if (!targetSymbolId) {
    return makeUnreachableResult(alert.id, 'unknown', `Could not locate enclosing symbol in "${relFile}:${line}".`, graph.sourceFiles.length, analyzedAt);
  }

  const symbolChain = findSymbolCallPath(graph, targetSymbolId);
  const targetSymbol = graph.symbolsById.get(targetSymbolId)!;
  if (!symbolChain) {
    return makeUnreachableResult(alert.id, 'deterministic', `Symbol "${targetSymbol.symbolName}" in "${relFile}:${line}" is not reachable from any application entry point.`, graph.sourceFiles.length, analyzedAt);
  }

  const callChain: CallGraphNode[] = symbolChain.map((symId) => {
    const sym = graph.symbolsById.get(symId)!;
    return { filePath: sym.filePath, symbolName: sym.symbolName, line: sym.startLine };
  });
  const proofPath = callChain.map((n) => `${n.filePath}:${n.line} (${n.symbolName})`);
  const entryNode = callChain[0]!;

  return {
    alertId: alert.id,
    reachable: true,
    confidence: 'deterministic',
    reason: `Symbol "${targetSymbol.symbolName}" at ${relFile}:${line} is reachable from "${entryNode.filePath}" via ${proofPath.join(' -> ')}.`,
    entrypoints: [entryNode],
    callChain,
    proofPath,
    analyzedFilesCount: graph.sourceFiles.length,
    analyzedAt,
  };
}

/**
 * Analyzes reachability for a single alert against a prebuilt repository call graph.
 */
export function analyzeAlertWithGraph(
  alert: SecurityAlert,
  graph: RepoCallGraph,
  analyzedAt: string = new Date().toISOString(),
): ReachabilityResult {
  if (graph.entryFiles.length === 0) {
    return {
      alertId: alert.id,
      reachable: false,
      confidence: 'unknown',
      reason: 'No application entry points found in repository.',
      entrypoints: [],
      callChain: [],
      proofPath: [],
      analyzedFilesCount: graph.sourceFiles.length,
      analyzedAt,
    };
  }

  if (alert.source === 'npm_audit') {
    return buildNpmReachabilityResult(alert, graph, analyzedAt);
  }
  return buildSonarReachabilityResult(alert, graph, analyzedAt);
}

/**
 * Builds the repository TypeScript/JavaScript call graph once and traces all alerts.
 */
export function analyzeReachabilityBatch(
  repoPath: string,
  alerts: readonly SecurityAlert[],
  now: () => string = () => new Date().toISOString(),
): ReachabilityResult[] {
  const graph = buildRepoCallGraph(repoPath);
  const analyzedAt = now();
  return alerts.map((alert) => analyzeAlertWithGraph(alert, graph, analyzedAt));
}
