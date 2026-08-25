declare namespace Cloudflare {
  interface Env {
    DB: D1Database;
    LINKS: KVNamespace;
    TEST_MIGRATIONS: Array<{ name: string; queries: string[] }>;
  }
}
