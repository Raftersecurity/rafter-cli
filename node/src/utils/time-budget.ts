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
