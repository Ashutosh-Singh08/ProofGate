import { Pool, type PoolClient, type PoolConfig, type QueryResult, type QueryResultRow } from 'pg';
import type { Logger } from '../logger';

/** Anything that can run a parameterised statement (pool or checked-out client). */
export interface Queryable {
  query<R extends QueryResultRow = QueryResultRow>(text: string, values?: unknown[]): Promise<QueryResult<R>>;
}

export interface Database extends Queryable {
  readonly pool: Pool;
  /** `true` when a trivial query succeeds. */
  health(): Promise<boolean>;
  /** Run `fn` inside a transaction, rolling back on any throw. */
  transaction<T>(fn: (client: PoolClient) => Promise<T>): Promise<T>;
  /** Graceful shutdown: waits for in-flight statements, then closes. */
  close(): Promise<void>;
}

export interface DatabaseOptions {
  connectionString: string;
  statementTimeoutMs?: number;
  max?: number;
  logger?: Logger;
  applicationName?: string;
}

export function createDatabase(options: DatabaseOptions): Database {
  const config: PoolConfig = {
    connectionString: options.connectionString,
    max: options.max ?? 10,
    // Every statement is bounded: a stuck query can never hold a connection
    // (and therefore the gate) forever.
    statement_timeout: options.statementTimeoutMs ?? 15_000,
    query_timeout: options.statementTimeoutMs ?? 15_000,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 10_000,
    application_name: options.applicationName ?? 'proofgate-server',
  };

  const pool = new Pool(config);

  pool.on('error', (error) => {
    options.logger?.error({ err: error }, 'idle postgres client error');
  });

  let closed = false;

  return {
    pool,
    query: async <R extends QueryResultRow = QueryResultRow>(text: string, values?: unknown[]) =>
      (await pool.query(text, values)) as QueryResult<R>,
    async health(): Promise<boolean> {
      try {
        await pool.query('SELECT 1');
        return true;
      } catch (error) {
        options.logger?.warn({ err: error }, 'postgres health check failed');
        return false;
      }
    },
    async transaction<T>(fn: (client: PoolClient) => Promise<T>): Promise<T> {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const result = await fn(client);
        await client.query('COMMIT');
        return result;
      } catch (error) {
        try {
          await client.query('ROLLBACK');
        } catch {
          /* the connection is already broken; pg will discard it */
        }
        throw error;
      } finally {
        client.release();
      }
    },
    async close(): Promise<void> {
      if (closed) return;
      closed = true;
      await pool.end();
    },
  };
}
