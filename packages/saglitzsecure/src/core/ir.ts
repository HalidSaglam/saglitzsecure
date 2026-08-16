import type { Span } from './types.js';

export type NodeId = number;
export type SymbolId = number;

export type IrKind =
  | 'module' | 'function' | 'class' | 'block'
  | 'call' | 'member' | 'identifier' | 'literal'
  | 'assign' | 'return' | 'if' | 'loop' | 'try' | 'throw'
  | 'import' | 'export' | 'decorator'
  | 'unknown';

export interface IrNode {
  id: NodeId;
  kind: IrKind;
  span: Span;
  parent: NodeId | null;
  children: NodeId[];
  /** The frontend's own node type name — for diagnostics and rule debugging. */
  nativeKind: string;
  text?: string;
  /** Populated in phase 1. */
  symbol?: SymbolId;
}

export interface SymbolTable {
  /** Populated in phase 1. Empty map in phase 0. */
  byId: ReadonlyMap<SymbolId, { id: SymbolId; name: string; declaredAt: Span }>;
}

export interface BasicBlock {
  id: number;
  nodes: NodeId[];
  successors: number[];
}

export interface CallGraphRef {
  edges: ReadonlyArray<{ from: SymbolId; to: SymbolId }>;
}

export interface IrFile {
  path: string;
  language: 'ts' | 'tsx' | 'js' | 'jsx' | 'swift';
  root: NodeId;
  nodes: ReadonlyMap<NodeId, IrNode>;
  symbols: SymbolTable;
  blocks?: readonly BasicBlock[];
  callGraph?: CallGraphRef;
}

export const EMPTY_SYMBOL_TABLE: SymbolTable = { byId: new Map() };
