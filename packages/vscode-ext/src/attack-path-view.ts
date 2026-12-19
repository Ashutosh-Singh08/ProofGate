/**
 * VS Code tree view over the pure attack-path model.
 *
 * This file imports `vscode` and therefore cannot be unit-tested here; the
 * logic it renders lives in `attack-path-model.ts`, which is tested.
 */

import * as vscode from 'vscode';
import type { FindingDto } from './protocol';
import { buildAttackPathTree, type AttackPathNode } from './attack-path-model';

const ICONS: Record<AttackPathNode['kind'], string> = {
  route: 'symbol-event',
  source: 'arrow-right-circle',
  call: 'symbol-method',
  sink: 'flame',
};

export class AttackPathTreeProvider implements vscode.TreeDataProvider<AttackPathNode> {
  private readonly emitter = new vscode.EventEmitter<AttackPathNode | undefined>();
  readonly onDidChangeTreeData: vscode.Event<AttackPathNode | undefined> = this.emitter.event;

  private roots: AttackPathNode[] = [];

  constructor(private readonly toUri: (filePath: string) => vscode.Uri) {}

  setFindings(findings: FindingDto[]): void {
    this.roots = buildAttackPathTree(findings);
    this.emitter.fire(undefined);
  }

  getTreeItem(node: AttackPathNode): vscode.TreeItem {
    const item = new vscode.TreeItem(
      node.label,
      node.children.length > 0 ? vscode.TreeItemCollapsibleState.Expanded : vscode.TreeItemCollapsibleState.None,
    );
    item.description = node.description;
    item.tooltip = node.detail ? `${node.label} — ${node.detail}` : node.label;
    item.contextValue = node.kind;
    item.iconPath = new vscode.ThemeIcon(ICONS[node.kind]);

    if (node.filePath && typeof node.line === 'number' && node.line > 0) {
      const line = Math.max(0, node.line - 1);
      item.command = {
        command: 'vscode.open',
        title: 'Open the location',
        arguments: [this.toUri(node.filePath), { selection: new vscode.Range(line, 0, line, 0) }],
      };
    }

    return item;
  }

  getChildren(node?: AttackPathNode): AttackPathNode[] {
    return node ? node.children : this.roots;
  }

  dispose(): void {
    this.emitter.dispose();
  }
}
