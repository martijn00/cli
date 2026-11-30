import { Context, Data, Duration, Effect, FileSystem, Layer, Option, Path } from "effect";
import { type DatabaseInstance, type Stack } from "@supabase/stack/effect";
import { initialization, postgres, type InitializationCommand } from "@supabase/stack/commands";
import { type ArtifactSelection } from "@supabase/stack/internal/artifacts";
import { Output } from "../shared/output/output.service.ts";
import {
  actionability,
  type CliErrorActionabilityDeclaration,
  CliSuggestionType,
  ErrorActionabilityId,
} from "../shared/telemetry/error-actionability.ts";
import { parseConnectionString } from "./db-config.parse.ts";
import type { DbConnectError } from "./db-connection.errors.ts";
import { DbConnection } from "./db-connection.service.ts";
import { dbConnectionLayer } from "./db-connection.sql-pg.layer.ts";
import {
  applyDatabaseOverlay,
  type ApplyDatabaseOverlayInput,
  type DbSetupError,
  ensureStackWebhookSchema,
  type SetupDatabaseOptions,
} from "./db-bootstrap/db-setup.ts";
import type { MigrationVaultError, VaultSecret } from "./vault.ts";

const DATABASE_SERVICES = ["auth", "storage", "realtime"] as const;
type DatabaseService = (typeof DATABASE_SERVICES)[number];

const isDatabaseService = (service: string): service is DatabaseService =>
  DATABASE_SERVICES.some((candidate) => candidate === service);

/** Selects the services whose database schemas the catalog provisions. */
export const catalogDatabaseServices = (
  services: ReadonlyArray<{ readonly service: string }>,
): ReadonlyArray<DatabaseService> =>
  services.flatMap(({ service }) => (isDatabaseService(service) ? [service] : []));

interface ServiceCredentials {
  readonly databaseUrl: string;
  readonly authDatabaseUrl: string;
  readonly storageDatabaseUrl: string;
}

export class StackCatalogSetupError extends Data.TaggedError("StackCatalogSetupError")<{
  readonly message: string;
  readonly suggestion?: string;
  /* Whether the suggestion includes a host command to run, recorded without its text. */
  readonly suggestsCommand?: boolean;
  readonly cause?: unknown;
}> {
  get [ErrorActionabilityId](): CliErrorActionabilityDeclaration {
    if (this.suggestion === undefined) return actionability.dbFinding;
    return this.suggestsCommand === true
      ? { ...actionability.dbConnection, suggestion_type: CliSuggestionType.RunCommand }
      : actionability.dbConnection;
  }
}

/* The remedy a failed catalog setup carries, for the command errors that wrap it. */
export const catalogSetupSuggestion = (cause: unknown): string | undefined =>
  cause instanceof StackCatalogSetupError ? cause.suggestion : undefined;

interface StackCatalogOverlay {
  readonly webhooks?: SetupDatabaseOptions["webhooks"];
  readonly webhooksEnabled: boolean;
  readonly apiAutoExposeNewTables: ApplyDatabaseOverlayInput["apiAutoExposeNewTables"];
  readonly vault: ReadonlyArray<VaultSecret>;
  readonly workdir: string;
  readonly announceRoles?: boolean;
}

export interface StackCatalogSetupInput {
  readonly target: {
    readonly stack: Stack;
    readonly database: DatabaseInstance;
    readonly databaseServices: ReadonlyArray<DatabaseService>;
    readonly selection: ArtifactSelection;
    /**
     * What a rerun after a failure does with an automatically assigned database port: `kept` when
     * this database outlives the failure, `configurable` when a new database is created that takes
     * `db.port` from the project config. Omitted, a new database gets a new automatic port.
     */
    readonly automaticPort?: "kept" | "configurable";
  };
  /** Project SQL for a first setup; omitted when only the catalog changes. */
  readonly overlay?: StackCatalogOverlay;
}

const catalogError = (cause: unknown): StackCatalogSetupError =>
  cause instanceof StackCatalogSetupError
    ? cause
    : new StackCatalogSetupError({
        message: cause instanceof Error ? cause.message : String(cause),
        cause,
      });

type StackCatalogSetupFailure =
  | StackCatalogSetupError
  | DbSetupError
  | MigrationVaultError
  | DbConnectError;

const credential = (
  credentials: Readonly<Record<string, string>>,
  name: string,
): Effect.Effect<string, StackCatalogSetupError> => {
  const value = credentials[name];
  return value === undefined
    ? Effect.fail(new StackCatalogSetupError({ message: `database credential ${name} is missing` }))
    : Effect.succeed(value);
};

const serviceCommand = (
  service: DatabaseService,
  databaseId: string,
  credentials: ServiceCredentials,
  storagePath: string,
  selection: ArtifactSelection,
): InitializationCommand => {
  switch (service) {
    case "auth":
      return initialization.auth({
        pin: selection.auth,
        databaseId,
        databaseUrl: credentials.authDatabaseUrl,
      });
    case "storage":
      return initialization.storage({
        pin: selection.storage,
        databaseId,
        databaseUrl: credentials.storageDatabaseUrl,
        filePath: storagePath,
      });
    case "realtime":
      return initialization.realtime({
        pin: selection.realtime,
        databaseId,
        databaseUrl: credentials.databaseUrl,
      });
  }
};

/* psql exits with this status when it cannot connect. */
const PSQL_CONNECTION_FAILED = 2;
/* libpq reports each address it tried on one line, with the reason that address failed. */
const ADDRESS_FAILURE = /^(?:psql: error: )?connection to server at .* failed: (.*)$/;
/* Reasons a connection attempt never reached the server; an answer such as an authentication request keeps the job's error. */
const DIAL_FAILURES = new Set([
  "timeout expired",
  "Connection refused",
  "No route to host",
  "Network is unreachable",
]);
/* Above the stack proxy's 10 second backend dial, so a lost backend ends with another reason. */
const PROBE_CONNECT_TIMEOUT_SECONDS = 12;
/* Docker's default Linux bridge gateway, the address the ufw example allows. */
const DOCKER_BRIDGE_GATEWAY = "172.17.0.1";

const FIREWALL_CAUSE =
  "One common cause is a host firewall that blocks traffic from containers to this machine.";
const DATABASE_ONLY =
  "This covers the database only; a service that calls another port on this machine, such as Auth sending mail, needs the same for that port.";

/**
 * `same` when a rerun dials this port again, `configurable` when the project config can pin it,
 * `new` when it can change on every run, and `unknown` when the database could not say.
 */
const firewallSuggestion = (
  port: number,
  dockerBridge: boolean,
  rerunPort: "same" | "configurable" | "new" | "unknown",
) => {
  if (rerunPort === "unknown")
    return `${FIREWALL_CAUSE} Allow TCP connections from containers to this machine, then rerun the command.`;
  if (rerunPort === "new")
    return `${FIREWALL_CAUSE} Port ${port} was assigned automatically and can change on every run, so a rule for that port alone may not help. Allow TCP connections from containers to this machine, then rerun the command.`;
  const allow = `TCP connections from containers to port ${port} on this machine${dockerBridge ? ` (with ufw, when Docker's default bridge is docker0 on 172.17.0.0/16: \`sudo ufw allow in on docker0 from 172.17.0.0/16 to ${DOCKER_BRIDGE_GATEWAY} port ${port} proto tcp\`)` : ""}`;
  return rerunPort === "same"
    ? `${FIREWALL_CAUSE} Allow ${allow}. ${DATABASE_ONLY}`
    : `${FIREWALL_CAUSE} Port ${port} was assigned automatically, and a rerun can pick a different one. To keep it, set \`db.port\` to ${port} in the project config; stacks that use the same port cannot run at the same time. Then allow ${allow}, and rerun the command. ${DATABASE_ONLY}`;
};

/**
 * A host firewall that blocks container traffic makes a setup job time out or fail without saying
 * why. When this machine reaches the database but a container of the database image cannot connect
 * to any of its addresses, the job's failure is replaced with one that names them. A timeout can
 * also be a startup reply that never came, so the message reports what psql saw and keeps the cause.
 */
const explainUnreachableDatabase = Effect.fn("StackCatalogSetup.explainUnreachableDatabase")(
  function* (
    target: StackCatalogSetupInput["target"],
    runtimeDatabaseUrl: string,
    hostDatabaseUrl: string,
    failure: StackCatalogSetupError,
  ) {
    /* Native jobs use the host's own database URL, so no container network sits in between. */
    if (runtimeDatabaseUrl === hostDatabaseUrl) return yield* failure;
    const dbConn = yield* DbConnection;
    const runtimeConnection = yield* parseConnectionString(runtimeDatabaseUrl);
    const hostConnection = yield* parseConnectionString(hostDatabaseUrl);
    if (runtimeConnection === undefined || hostConnection === undefined) return yield* failure;
    const hostConnects = yield* Effect.scoped(
      dbConn.connect(hostConnection, { isLocal: true, dnsResolver: "native" }),
    ).pipe(Effect.isSuccess);
    if (!hostConnects) return yield* failure;
    const decoder = new TextDecoder();
    let stderr = "";
    const probe = yield* target.stack.commands
      .run(postgres.psql({ pin: target.selection.database }), {
        args: ["--no-password", "--command", ""],
        env: {
          PGHOST: runtimeConnection.host,
          PGPORT: String(runtimeConnection.port),
          /* A user name only, so libpq never looks up the container's user; no password is sent. */
          PGUSER: runtimeConnection.user,
          PGCONNECT_TIMEOUT: String(PROBE_CONNECT_TIMEOUT_SECONDS),
          /* Untranslated libpq messages, which the address rule reads. */
          LC_ALL: "C",
        },
        stdout: () => Effect.void,
        stderr: (bytes) =>
          Effect.sync(() => {
            stderr += decoder.decode(bytes, { stream: true });
          }),
      })
      .pipe(Effect.option);
    const attempts = stderr.split("\n").flatMap((line) => {
      const attempt = ADDRESS_FAILURE.exec(line.trim());
      return attempt === null ? [] : [{ line: attempt[0], reason: attempt[1] ?? "" }];
    });
    /* An address that answered, or no usable evidence, means the connection is not what failed the job. */
    const unreachable =
      Option.isSome(probe) &&
      probe.value.exitCode === PSQL_CONNECTION_FAILED &&
      attempts.length > 0 &&
      attempts.every((attempt) => DIAL_FAILURES.has(attempt.reason));
    yield* Effect.annotateCurrentSpan({
      "probe.address_count": attempts.length,
      "probe.unreachable": unreachable,
    });
    if (!unreachable) return yield* failure;
    const dockerBridge = attempts.some((attempt) =>
      attempt.line.includes(`(${DOCKER_BRIDGE_GATEWAY})`),
    );
    /* A port the database was created with stays the same on every run. */
    const fixedPort = yield* target.database.status.pipe(
      Effect.map(
        ({ config }) =>
          config.service === "database" && typeof config.endpoints?.sql?.port === "number",
      ),
      Effect.option,
    );
    const rerunPort =
      target.automaticPort === "kept" || Option.contains(fixedPort, true)
        ? "same"
        : Option.isNone(fixedPort)
          ? "unknown"
          : target.automaticPort === "configurable"
            ? "configurable"
            : "new";
    return yield* new StackCatalogSetupError({
      message: `containers could not connect to the database through ${runtimeConnection.host}:${runtimeConnection.port}\n${attempts.map((attempt) => attempt.line).join("\n")}`,
      suggestion: firewallSuggestion(runtimeConnection.port, dockerBridge, rerunPort),
      suggestsCommand: dockerBridge && (rerunPort === "same" || rerunPort === "configurable"),
      cause: failure,
    });
  },
);

const applyCatalog = Effect.fn("StackCatalogSetup.apply")(function* (
  input: StackCatalogSetupInput,
) {
  const dbConn = yield* DbConnection;
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  yield* Effect.annotateCurrentSpan("service.count", input.target.databaseServices.length);
  const runtimeCredentials = yield* input.target.database
    .credentials({ from: "runtime" })
    .pipe(Effect.mapError(catalogError));
  const hostCredentials = yield* input.target.database
    .credentials({ from: "host" })
    .pipe(Effect.mapError(catalogError));
  yield* Effect.scoped(
    Effect.gen(function* () {
      const runtimeDatabaseUrl = yield* credential(runtimeCredentials, "databaseUrl");
      const authDatabaseUrl = yield* credential(runtimeCredentials, "authDatabaseUrl");
      const storageDatabaseUrl = yield* credential(runtimeCredentials, "storageDatabaseUrl");
      const hostDatabaseUrl = yield* credential(hostCredentials, "databaseUrl");
      const serviceCredentials: ServiceCredentials = {
        databaseUrl: runtimeDatabaseUrl,
        authDatabaseUrl,
        storageDatabaseUrl,
      };
      const storagePath = yield* fs
        .makeTempDirectoryScoped({ prefix: "supabase-stack-catalog-storage-" })
        .pipe(Effect.mapError(catalogError));

      yield* Effect.forEach(
        input.target.databaseServices,
        (service) =>
          input.target.stack.commands
            .run(
              serviceCommand(
                service,
                input.target.database.id,
                serviceCredentials,
                storagePath,
                input.target.selection,
              ),
            )
            .pipe(
              Effect.asVoid,
              Effect.mapError(catalogError),
              Effect.withSpan("StackCatalogSetup.initializeCatalogService", {
                attributes: { service, operation: "initialize" },
              }),
            ),
        { concurrency: "unbounded", discard: true },
      ).pipe(
        Effect.catch((failure) =>
          explainUnreachableDatabase(
            input.target,
            runtimeDatabaseUrl,
            hostDatabaseUrl,
            failure,
          ).pipe(
            /* One budget for the host check and the probe: two addresses at the connect timeout, plus the container's start. */
            Effect.timeoutOrElse({
              duration: Duration.seconds(2 * PROBE_CONNECT_TIMEOUT_SECONDS + 30),
              orElse: () => Effect.fail(failure),
            }),
          ),
        ),
      );

      const connection = yield* parseConnectionString(hostDatabaseUrl);
      if (connection === undefined)
        return yield* new StackCatalogSetupError({
          message: "failed to parse database URL for catalog overlay",
        });
      const session = yield* dbConn.connect(connection, {
        isLocal: true,
        dnsResolver: "native",
      });
      const sqlPath = yield* fs
        .makeTempDirectoryScoped({ prefix: "supabase-stack-catalog-sql-" })
        .pipe(Effect.mapError(catalogError));
      yield* ensureStackWebhookSchema(session, fs, path, sqlPath);
      const { overlay } = input;
      if (overlay === undefined) return;
      const projectSession = yield* dbConn.connect(
        { ...connection, user: "postgres" },
        { isLocal: true, dnsResolver: "native" },
      );
      yield* applyDatabaseOverlay(projectSession, fs, path, overlay.workdir, {
        webhooksEnabled: overlay.webhooksEnabled,
        apiAutoExposeNewTables: overlay.apiAutoExposeNewTables,
        vault: overlay.vault,
        webhooks: overlay.webhooks,
        announceRoles: overlay.announceRoles,
      }).pipe(Effect.withSpan("StackCatalogSetup.applyOverlay"));
    }),
  );
});

export class StackCatalogSetup extends Context.Service<
  StackCatalogSetup,
  {
    readonly apply: (
      input: StackCatalogSetupInput,
    ) => Effect.Effect<void, StackCatalogSetupFailure, Output | FileSystem.FileSystem | Path.Path>;
  }
>()("supabase/cli/StackCatalogSetup") {}

export const stackCatalogSetupLayer = Layer.effect(
  StackCatalogSetup,
  Effect.gen(function* () {
    const dbConn = yield* DbConnection;
    return StackCatalogSetup.of({
      apply: (input) => applyCatalog(input).pipe(Effect.provideService(DbConnection, dbConn)),
    });
  }),
).pipe(Layer.provide(dbConnectionLayer));
