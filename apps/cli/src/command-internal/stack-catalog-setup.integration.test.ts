import { BunCrypto, BunServices } from "@effect/platform-bun";
import { describe, expect, it } from "@effect/vitest";
import {
  Deferred,
  Effect,
  Exit,
  FileSystem,
  Fiber,
  Layer,
  Option,
  Path,
  Redacted,
  Ref,
  Result,
  Schema,
  Stream,
} from "effect";
import { FetchHttpClient } from "effect/http";
import {
  create,
  StackError,
  type DatabaseInstance,
  type PostgresCommandOptions,
  type Stack,
} from "@supabase/stack/effect";
import { postgres } from "@supabase/stack/commands";
import { mockOutput } from "../../tests/helpers/mocks.ts";
import type { Command } from "@supabase/stack/commands";
import { ensureStackWebhookSchema } from "./db-bootstrap/db-setup.ts";
import { parseConnectionString } from "./db-config.parse.ts";
import { DbConnection, type DbSession } from "./db-connection.service.ts";
import { dbConnectionLayer } from "./db-connection.sql-pg.layer.ts";
import { stackCatalogSetupLayer, StackCatalogSetup } from "./stack-catalog-setup.ts";
import { causeDeclaration } from "../shared/telemetry/error-actionability.ts";
import { destroyTestStack } from "../../tests/helpers/stack-cleanup.ts";
import { stackArtifactCacheRoot } from "../../tests/helpers/stack-artifacts.ts";
import { selection } from "../../tests/helpers/pins.ts";

const cacheRoot = stackArtifactCacheRoot;
const decodeJson = Schema.decodeSync(Schema.fromJsonString(Schema.Unknown));
const jwtSecret = "stack-catalog-setup-integration-secret";

describe("stack catalog setup", { timeout: 180_000 }, () => {
  for (const runtime of ["native", "docker"] as const) {
    it.live(
      `initializes service schemas without temporary services on a stopped ${runtime} composition`,
      () => {
        const buildOutput = mockOutput();
        const callOutput = mockOutput();
        return Effect.scoped(
          Effect.gen(function* () {
            const fs = yield* FileSystem.FileSystem;
            const root = yield* fs.makeTempDirectoryScoped({ prefix: `stack-catalog-${runtime}-` });
            yield* fs.makeDirectory(`${root}/supabase`, { recursive: true });
            yield* fs.writeFileString(
              `${root}/supabase/roles.sql`,
              "CREATE TABLE IF NOT EXISTS public.catalog_overlay(owner uuid REFERENCES auth.users(id), session_id uuid REFERENCES auth.sessions(id), upload_id text REFERENCES storage.s3_multipart_uploads(id), value text NOT NULL);\n",
            );
            const stack = yield* create({
              projectRoot: root,
              stateRoot: `${root}/state`,
              cacheRoot,
              runtime,
            });
            yield* Effect.acquireUseRelease(
              Effect.succeed(stack),
              (stack) =>
                Effect.gen(function* () {
                  const members = yield* stack.composition.supabase([
                    {
                      service: "database",
                      pin: selection.database,
                      config: {
                        databasePassword: Redacted.make("postgres"),
                        jwtSecret: Redacted.make(jwtSecret),
                        jwtExpiry: 3600,
                      },
                      endpoints: { sql: { port: "auto" } },
                    },
                    {
                      service: "auth",
                      pin: selection.auth,
                      config: { jwtSecret },
                      endpoints: { http: { port: "auto" } },
                    },
                    {
                      service: "storage",
                      pin: selection.storage,
                      config: {
                        jwtSecret,
                        filePath: `${root}/unused-storage`,
                      },
                      endpoints: { http: { port: "auto" } },
                    },
                    {
                      service: "realtime",
                      pin: selection.realtime,
                      config: { jwtSecret },
                      endpoints: { http: { port: "auto" }, rpc: { port: "auto" } },
                    },
                  ]);
                  const database = members.find((member) => member.service === "database");
                  if (database === undefined) return yield* Effect.die("database member missing");
                  yield* database.start;
                  yield* database.ready;
                  const runtimeCredentials = yield* database.credentials({ from: "runtime" });
                  const databaseUrl = runtimeCredentials.databaseUrl;
                  if (databaseUrl === undefined) return yield* Effect.die("database URL missing");

                  const setup = yield* Effect.service(StackCatalogSetup);
                  yield* setup
                    .apply({
                      target: {
                        stack,
                        database,
                        databaseServices: ["auth", "storage", "realtime"],
                        selection,
                      },
                      overlay: {
                        webhooks: "enabled",
                        webhooksEnabled: true,
                        apiAutoExposeNewTables: Option.none(),
                        vault: [],
                        workdir: root,
                        announceRoles: true,
                      },
                    })
                    .pipe(Effect.provide(callOutput.layer));
                  expect(callOutput.stderrText).toContain("Seeding globals from roles.sql...");
                  const rows: Array<string> = [];
                  const errors: Array<string> = [];
                  const query = yield* stack.commands.run(
                    postgres.psql({ pin: selection.database }),
                    {
                      args: ["--dbname", databaseUrl, "-At"],
                      stdin: Stream.make(
                        new TextEncoder().encode(
                          "select coalesce(to_regclass('auth.users')::text,'missing'), coalesce(to_regclass('auth.sessions')::text,'missing'), coalesce(to_regclass('storage.objects')::text,'missing'), coalesce(to_regclass('storage.s3_multipart_uploads')::text,'missing'), coalesce(to_regclass('realtime.messages')::text,'missing'), coalesce(to_regclass('realtime.subscription')::text,'missing'), coalesce(to_regclass('public.catalog_overlay')::text,'missing'), coalesce(to_regprocedure('supabase_functions.http_request()')::text,'missing'), (select tableowner from pg_tables where tablename = 'catalog_overlay');",
                        ),
                      ),
                      stdout: (bytes) =>
                        Effect.sync(() => rows.push(new TextDecoder().decode(bytes))),
                      stderr: (bytes) =>
                        Effect.sync(() => errors.push(new TextDecoder().decode(bytes))),
                    },
                  );
                  expect(query.exitCode, errors.join("")).toBe(0);
                  expect(rows.join("").trim()).toBe(
                    "users|sessions|storage.objects|storage.s3_multipart_uploads|realtime.messages|realtime.subscription|catalog_overlay|supabase_functions.http_request()|postgres",
                  );
                  // pg_net queues webhook requests under the image's function policy.
                  const pgNet: Array<string> = [];
                  const pgNetQuery = yield* stack.commands.run(
                    postgres.psql({ pin: selection.database }),
                    {
                      args: ["--dbname", databaseUrl, "-Atq", "-v", "ON_ERROR_STOP=1"],
                      stdin: Stream.make(
                        new TextEncoder().encode(
                          "begin; create table public.catalog_hook(id int); create trigger catalog_hook after insert on public.catalog_hook for each row execute function supabase_functions.http_request('http://127.0.0.1:9', 'POST', '{}', '{}', '1000'); insert into public.catalog_hook values (1); select (select count(*) from net.http_request_queue) || ';' || string_agg(format('%s:secdef=%s:search_path=%s', proname, prosecdef::text, (exists (select from unnest(proconfig) as setting where setting like 'search_path=%'))::text), ',' order by proname) from pg_proc where pronamespace = 'net'::regnamespace and proname in ('http_get', 'http_post'); rollback;",
                        ),
                      ),
                      stdout: (bytes) =>
                        Effect.sync(() => pgNet.push(new TextDecoder().decode(bytes))),
                      stderr: (bytes) =>
                        Effect.sync(() => errors.push(new TextDecoder().decode(bytes))),
                    },
                  );
                  expect(pgNetQuery.exitCode, errors.join("")).toBe(0);
                  expect(pgNet.join("").trim()).toBe(
                    "1;http_get:secdef=false:search_path=false,http_post:secdef=false:search_path=false",
                  );

                  // The main database already has supabase_functions, so race on a fresh one.
                  const hostDatabaseUrl = (yield* database.credentials({ from: "host" }))
                    .databaseUrl;
                  if (hostDatabaseUrl === undefined)
                    return yield* Effect.die("host database URL missing");
                  const host = yield* parseConnectionString(hostDatabaseUrl);
                  if (host === undefined) return yield* Effect.die("host database URL unparseable");
                  yield* Effect.scoped(
                    Effect.gen(function* () {
                      const path = yield* Path.Path;
                      const db = yield* DbConnection;
                      const admin = yield* db.connect(host, {
                        isLocal: true,
                        dnsResolver: "native",
                      });
                      yield* admin.exec("create database webhook_schema_race");
                      const race = { ...host, database: "webhook_schema_race" };
                      const [first, second] = yield* Effect.all([
                        db.connect(race, { isLocal: true, dnsResolver: "native" }),
                        db.connect(race, { isLocal: true, dnsResolver: "native" }),
                      ]);
                      const missing = first.query(
                        "select to_regnamespace('supabase_functions') is null as missing",
                      );
                      expect(yield* missing).toEqual([{ missing: true }]);
                      const ensure = Effect.fn(function* (session: DbSession) {
                        const sqlPath = yield* fs.makeTempDirectoryScoped({
                          prefix: "webhook-race-",
                        });
                        yield* ensureStackWebhookSchema(session, fs, path, sqlPath);
                      });
                      yield* Effect.all([ensure(first), ensure(second)], {
                        concurrency: "unbounded",
                      });
                      expect(yield* missing).toEqual([{ missing: false }]);
                    }),
                  );

                  const credentials = yield* stack.credentials.get;
                  if (credentials === undefined)
                    return yield* Effect.die("stack credentials missing");
                  const tenantJwks: Array<string> = [];
                  const tenantJwksQuery = yield* stack.commands.run(
                    postgres.psql({ pin: selection.database }),
                    {
                      args: ["--dbname", databaseUrl, "-At"],
                      stdin: Stream.make(
                        new TextEncoder().encode(
                          "SELECT jwt_jwks::text FROM _realtime.tenants WHERE external_id = 'realtime-dev';",
                        ),
                      ),
                      stdout: (bytes) =>
                        Effect.sync(() => tenantJwks.push(new TextDecoder().decode(bytes))),
                      stderr: (bytes) =>
                        Effect.sync(() => errors.push(new TextDecoder().decode(bytes))),
                    },
                  );
                  expect(tenantJwksQuery.exitCode, errors.join("")).toBe(0);
                  expect(decodeJson(tenantJwks.join("").trim())).toEqual(
                    decodeJson(credentials.jwks),
                  );

                  const realtime = members.find((member) => member.service === "realtime");
                  if (realtime === undefined) return yield* Effect.die("realtime member missing");
                  yield* realtime.start;
                  yield* realtime.ready;
                  yield* realtime.stop;

                  const listed = yield* stack.services.list;
                  expect(listed.map((instance) => instance.id).sort()).toEqual(
                    members.map((instance) => instance.id).sort(),
                  );
                  for (const instance of listed) {
                    if (instance.service !== "database")
                      expect((yield* instance.status).lifecycle).toBe("stopped");
                  }

                  /* The probe and its diagnostic must name the port of the runtime database URL. */
                  const runtimeDatabase = yield* parseConnectionString(databaseUrl);
                  if (runtimeDatabase === undefined)
                    return yield* Effect.die("runtime database URL unparseable");
                  const runControlledSetup = Effect.fn("StackCatalogSetup.integration.controlled")(
                    function* (
                      mode:
                        | "failure"
                        | "unreachable"
                        | "refused"
                        | "pinned"
                        | "configurable"
                        | "renewed"
                        | "unknown"
                        | "exited"
                        | "mixed"
                        | "rejected"
                        | "closed"
                        | "silent"
                        | "interruption",
                    ) {
                      const storageReady = yield* Deferred.make<void>();
                      const authReady = yield* Deferred.make<void>();
                      const releaseStorage = yield* Deferred.make<void>();
                      const releaseAuth = yield* Deferred.make<void>();
                      const temporaryDirectory = yield* Ref.make<string | undefined>(undefined);
                      const dispatched: Array<{ type: string; image: string }> = [];
                      const rechecks: Array<{
                        image: string;
                        args: ReadonlyArray<string> | undefined;
                        env: Readonly<Record<string, string>> | undefined;
                      }> = [];
                      const selected = {
                        ...selection,
                        auth: { ...selection.auth, image: "registry.test/auth@sha256:selected" },
                        storage: {
                          ...selection.storage,
                          image: "registry.test/storage@sha256:selected",
                        },
                      };
                      const controlledStack: Stack = {
                        ...stack,
                        commands: {
                          ...stack.commands,
                          run: <E, R>(
                            invocation: Command,
                            options?: Partial<PostgresCommandOptions<E, R>>,
                          ) => {
                            /* This is the connection recheck that follows a failed setup job. */
                            if (!("type" in invocation)) {
                              rechecks.push({
                                image: invocation.pin.image,
                                args: options?.args,
                                env: options?.env,
                              });
                              const port = options?.env?.["PGPORT"];
                              const server = `psql: error: connection to server at "host.supabase.internal" (172.17.0.1), port ${port} failed:`;
                              const ipv6 = `connection to server at "host.supabase.internal" (fd00::1), port ${port} failed:`;
                              /* Both addresses time out on Docker's default bridge. */
                              const bridgeTimeout = `${server} timeout expired\n${ipv6} timeout expired\n`;
                              const psqlStderr = {
                                failure: undefined,
                                interruption: undefined,
                                unreachable: bridgeTimeout,
                                pinned: bridgeTimeout,
                                configurable: bridgeTimeout,
                                renewed: bridgeTimeout,
                                unknown: bridgeTimeout,
                                /* These dial failures come with another exit status, so the job's error stays. */
                                exited: bridgeTimeout,
                                /* This address is another runtime's gateway, where the ufw example does not apply. */
                                refused: `psql: error: connection to server at "host.supabase.internal" (10.88.0.1), port ${port} failed: Connection refused\n`,
                                /* One address answered with an authentication request, so the dial is not what failed. */
                                mixed: `${server} timeout expired\n${ipv6} fe_sendauth: no password supplied\n`,
                                rejected: `${server} fe_sendauth: no password supplied\n`,
                                /* The stack proxy accepted the connection, then lost its backend. */
                                closed: `${server} server closed the connection unexpectedly\n\tThis probably means the server terminated abnormally\n`,
                                silent: "",
                              }[mode];
                              return (
                                psqlStderr === undefined
                                  ? Effect.void
                                  : (options?.stderr?.(new TextEncoder().encode(psqlStderr)) ??
                                    Effect.void)
                              ).pipe(
                                Effect.as({
                                  jobId: "controlled-recheck",
                                  exitCode:
                                    psqlStderr === undefined ? 0 : mode === "exited" ? 1 : 2,
                                }),
                              );
                            }
                            if ("pin" in invocation)
                              dispatched.push({
                                type: invocation.type,
                                image: invocation.pin.image,
                              });
                            if (invocation.type === "storage.initialize")
                              return Ref.set(temporaryDirectory, invocation.filePath).pipe(
                                Effect.andThen(Deferred.succeed(storageReady, undefined)),
                                Effect.andThen(Deferred.await(releaseStorage)),
                                Effect.as({ jobId: "controlled-storage", exitCode: 0 as const }),
                              );
                            if (mode === "interruption")
                              return Deferred.succeed(authReady, undefined).pipe(
                                Effect.andThen(Deferred.await(releaseAuth)),
                                Effect.as({ jobId: "controlled-auth", exitCode: 0 as const }),
                              );
                            return Deferred.await(storageReady).pipe(
                              Effect.andThen(
                                Effect.fail(
                                  new StackError({
                                    operation: "initialize",
                                    message: "controlled Auth initialization failure",
                                  }),
                                ),
                              ),
                            );
                          },
                        },
                      };
                      /* A database created with a numbered port reports it as fixed. */
                      const pinnedDatabase: DatabaseInstance = {
                        ...database,
                        status: database.status.pipe(
                          Effect.map((observed) =>
                            observed.config.service === "database"
                              ? {
                                  ...observed,
                                  config: {
                                    ...observed.config,
                                    endpoints: { sql: { port: runtimeDatabase.port } },
                                  },
                                }
                              : observed,
                          ),
                        ),
                      };
                      /* A database whose status cannot be read leaves its port's lifetime unknown. */
                      const silentDatabase: DatabaseInstance = {
                        ...database,
                        status: Effect.fail(
                          new StackError({
                            operation: "status",
                            message: "controlled status failure",
                          }),
                        ),
                      };
                      const beforeOutput = callOutput.stderrText;
                      const run = setup
                        .apply({
                          target: {
                            stack: controlledStack,
                            database:
                              mode === "pinned"
                                ? pinnedDatabase
                                : mode === "unknown"
                                  ? silentDatabase
                                  : database,
                            databaseServices: ["auth", "storage"],
                            selection: selected,
                            ...(mode === "unreachable" || mode === "refused"
                              ? { automaticPort: "kept" as const }
                              : mode === "configurable" || mode === "unknown"
                                ? { automaticPort: "configurable" as const }
                                : {}),
                          },
                          overlay: {
                            webhooks: "disabled",
                            webhooksEnabled: false,
                            apiAutoExposeNewTables: Option.none(),
                            vault: [],
                            workdir: root,
                            announceRoles: true,
                          },
                        })
                        .pipe(Effect.provide(callOutput.layer));

                      if (mode !== "interruption") {
                        const result = yield* Effect.result(run);
                        expect(Result.isFailure(result)).toBe(true);
                        /* Native jobs share the host's address, so only containers are rechecked. */
                        if (
                          Result.isFailure(result) &&
                          (mode === "unreachable" ||
                            mode === "refused" ||
                            mode === "pinned" ||
                            mode === "configurable" ||
                            mode === "renewed" ||
                            mode === "unknown") &&
                          runtime === "docker"
                        ) {
                          const port = runtimeDatabase.port;
                          const lines =
                            mode === "refused"
                              ? `psql: error: connection to server at "host.supabase.internal" (10.88.0.1), port ${port} failed: Connection refused`
                              : `psql: error: connection to server at "host.supabase.internal" (172.17.0.1), port ${port} failed: timeout expired\nconnection to server at "host.supabase.internal" (fd00::1), port ${port} failed: timeout expired`;
                          /* The ufw example is printed only for a port a rerun dials again, and only when the failed address is Docker's default bridge. */
                          const ufw =
                            mode === "refused"
                              ? ""
                              : ` (with ufw, when Docker's default bridge is docker0 on 172.17.0.0/16: \`sudo ufw allow in on docker0 from 172.17.0.0/16 to 172.17.0.1 port ${port} proto tcp\`)`;
                          const cause =
                            "One common cause is a host firewall that blocks traffic from containers to this machine.";
                          const databaseOnly =
                            "This covers the database only; a service that calls another port on this machine, such as Auth sending mail, needs the same for that port.";
                          expect(result.failure).toMatchObject({
                            message: `containers could not connect to the database through host.supabase.internal:${port}\n${lines}`,
                            suggestion:
                              mode === "unknown"
                                ? `${cause} Allow TCP connections from containers to this machine, then rerun the command.`
                                : mode === "renewed"
                                  ? `${cause} Port ${port} was assigned automatically and can change on every run, so a rule for that port alone may not help. Allow TCP connections from containers to this machine, then rerun the command.`
                                  : mode === "configurable"
                                    ? `${cause} Port ${port} was assigned automatically, and a rerun can pick a different one. To keep it, set \`db.port\` to ${port} in the project config; stacks that use the same port cannot run at the same time. Then allow TCP connections from containers to port ${port} on this machine${ufw}, and rerun the command. ${databaseOnly}`
                                    : `${cause} Allow TCP connections from containers to port ${port} on this machine${ufw}. ${databaseOnly}`,
                          });
                          expect(causeDeclaration(result.failure)).toMatchObject({
                            error_category: "db_connection",
                            /* Only a printed ufw example counts as a command; other advice is firewall configuration. */
                            suggestion_type:
                              mode === "refused" || mode === "renewed" || mode === "unknown"
                                ? "update_config"
                                : "run_command",
                          });
                          expect(causeDeclaration(result.failure)).not.toHaveProperty(
                            "suggested_command",
                          );
                        } else if (Result.isFailure(result))
                          expect(result.failure.message).toContain(
                            "controlled Auth initialization failure",
                          );
                      } else {
                        const fiber = yield* Effect.forkScoped(run);
                        yield* Deferred.await(storageReady);
                        yield* Deferred.await(authReady);
                        yield* Fiber.interrupt(fiber);
                        const exit = yield* Fiber.await(fiber);
                        expect(Exit.hasInterrupts(exit)).toBe(true);
                      }

                      expect(rechecks).toEqual(
                        runtime === "docker" && mode !== "interruption"
                          ? [
                              {
                                image: selected.database.image,
                                /* The probe has no password to send or prompt for, so a server it reaches answers by asking for one. */
                                args: ["--no-password", "--command", ""],
                                env: {
                                  PGHOST: "host.supabase.internal",
                                  PGPORT: String(runtimeDatabase.port),
                                  PGUSER: expect.any(String),
                                  /* The timeout is above the stack proxy's backend dial bound. */
                                  PGCONNECT_TIMEOUT: "12",
                                  LC_ALL: "C",
                                },
                              },
                            ]
                          : [],
                      );
                      expect(dispatched.toSorted((a, b) => a.type.localeCompare(b.type))).toEqual([
                        { type: "auth.initialize", image: selected.auth.image },
                        { type: "storage.initialize", image: selected.storage.image },
                      ]);
                      expect(callOutput.stderrText).toBe(beforeOutput);
                      const temporaryPath = yield* Ref.get(temporaryDirectory);
                      if (temporaryPath === undefined)
                        return yield* Effect.die("temporary storage directory was not created");
                      expect(yield* fs.exists(temporaryPath)).toBe(false);
                      const current = yield* stack.services.list;
                      expect(current.map((instance) => instance.id).sort()).toEqual(
                        members.map((instance) => instance.id).sort(),
                      );
                    },
                  );

                  yield* runControlledSetup("failure");
                  yield* runControlledSetup("unreachable");
                  yield* runControlledSetup("refused");
                  yield* runControlledSetup("pinned");
                  yield* runControlledSetup("configurable");
                  yield* runControlledSetup("renewed");
                  yield* runControlledSetup("unknown");
                  yield* runControlledSetup("exited");
                  yield* runControlledSetup("mixed");
                  yield* runControlledSetup("rejected");
                  yield* runControlledSetup("closed");
                  yield* runControlledSetup("silent");
                  yield* runControlledSetup("interruption");
                }),
              destroyTestStack,
            );
          }),
        ).pipe(
          Effect.provide(
            Layer.mergeAll(
              FetchHttpClient.layer,
              buildOutput.layer,
              stackCatalogSetupLayer,
              dbConnectionLayer,
            ).pipe(Layer.provideMerge(Layer.merge(BunServices.layer, BunCrypto.layer))),
          ),
        );
      },
    );
  }
});
