#!/usr/bin/env node
/**
 * stdio entry point: `node packages/lsp/dist/bin.js`.
 *
 * The VS Code client spawns this file; nothing else in the package talks to
 * stdio.
 */

import { ProposedFeatures, createConnection } from 'vscode-languageserver/node';
import { startServer } from './server';

const connection = createConnection(ProposedFeatures.all);
startServer(connection);
connection.listen();
