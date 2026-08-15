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
  /** Ön uca özgü orijinal düğüm tipi adı — teşhis ve kural hata ayıklaması için. */
  nativeKind: string;
  text?: string;
  /** Faz 1'de dolar. */
  symbol?: SymbolId;
}

export interface SymbolTable {
  /** Faz 1'de dolar. Faz 0'da boş harita. */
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
