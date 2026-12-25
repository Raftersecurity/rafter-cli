import vm from "vm";

/**
 * Run `work`, but no longer than `ms`, whatever it is doing: V8 stops even a
 * regular expression that is still matching. Undefined when it was stopped.
 */
export function atMost<T>(ms: number, work: () => T): T | undefined {
  let result: T | undefined;
  try {
    vm.runInNewContext("run()", { run: () => { result = work(); } }, { timeout: Math.max(1, Math.floor(ms)) });
    return result;
  } catch (error: any) {
    if (error?.code === "ERR_SCRIPT_EXECUTION_TIMEOUT") return undefined;
    throw error;
  }
}

/** Thrown when a scan's time is up. `partial` holds what it had found by then. */
export class TimeUp extends Error {
  partial: unknown[] = [];
  constructor() {
    super("time budget used up");
  }
}

/** How long a scan may still run. The default never ends. */
export class TimeBudget {
  constructor(private readonly deadline = Infinity) {}

  /** `timeout` for a child process: at least 1, because 0 means none. */
  get childTimeout(): number | undefined {
    return this.deadline === Infinity ? undefined : Math.max(1, Math.floor(this.deadline - Date.now()));
  }

  check(): void {
    if (Date.now() > this.deadline) throw new TimeUp();
  }

  /** Run a child process that was given `childTimeout`. */
  child<T>(run: () => T): T {
    this.check();
    try {
      return run();
    } catch (error: any) {
      if (error?.code === "ETIMEDOUT") throw new TimeUp();
      throw error;
    }
  }
}
