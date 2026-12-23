/** What each CI provider's environment makes a remote scan submit. */
import fs from "fs";
import os from "os";
import path from "path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { detectRepo, parseRemote } from "../src/utils/git.js";

const CI_VARS = /^(GITHUB_|GITLAB_CI|CI_|CIRCLE|BITBUCKET_)/;

beforeEach(() => {
  for (const name of Object.keys(process.env)) {
    if (CI_VARS.test(name)) vi.stubEnv(name, undefined as unknown as string);
  }
});
afterEach(() => vi.unstubAllEnvs());

function env(vars: Record<string, string>) {
  for (const [k, v] of Object.entries(vars)) vi.stubEnv(k, v);
  return detectRepo({ quiet: true });
}

function forkEvent(headRepo: string): string {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "rafter-ev-")), "event.json");
  fs.writeFileSync(file, JSON.stringify({ pull_request: { head: { repo: { full_name: headRepo } } } }));
  return file;
}

describe("CI checkout detection", () => {
  const gh = { GITHUB_REPOSITORY: "o/r", GITHUB_SERVER_URL: "https://github.com" };

  it("scans a GitHub pull request's head branch, not its merge ref", () => {
    const got = env({ ...gh, GITHUB_REF_NAME: "12/merge", GITHUB_HEAD_REF: "feat" });
    expect(got).toMatchObject({ repo: "o/r", branch: "feat" });
    expect(got.provider).toBeUndefined();
  });

  it("refuses a fork's pull request instead of scanning the base branch of the same name", () => {
    expect(() =>
      env({ ...gh, GITHUB_REF_NAME: "12/merge", GITHUB_HEAD_REF: "main", GITHUB_EVENT_PATH: forkEvent("stranger/r") })
    ).toThrow(/comes from a fork.*rafter secrets/s);
  });

  it("does not send a Codeberg Actions repo to GitHub", () => {
    const got = env({ GITHUB_REPOSITORY: "o/r", GITHUB_REF_NAME: "main", GITHUB_SERVER_URL: "https://codeberg.org" });
    expect(got).toMatchObject({ provider: "gitea", repo_url: "https://codeberg.org/o/r" });
  });

  it("refuses a self-hosted Actions server rather than scanning github.com", () => {
    expect(() =>
      env({ GITHUB_REPOSITORY: "o/r", GITHUB_REF_NAME: "main", GITHUB_SERVER_URL: "https://git.corp.example" })
    ).toThrow(/cannot reach repositories on "git.corp.example"/);
  });

  const gl = { GITLAB_CI: "true", CI_SERVER_HOST: "gitlab.com", CI_PROJECT_PATH: "g/sub/proj" };

  it.each([
    ["branch", { CI_COMMIT_BRANCH: "main" }, "main"],
    ["merge request", { CI_MERGE_REQUEST_SOURCE_BRANCH_NAME: "feat" }, "feat"],
    ["tag", { CI_COMMIT_TAG: "v1" }, "v1"],
  ])("handles a GitLab %s pipeline with its subgroup path", (_kind, vars, branch) => {
    expect(env({ ...gl, ...vars })).toMatchObject({
      repo: "g/sub/proj", branch, provider: "gitlab", repo_url: "https://gitlab.com/g/sub/proj",
    });
  });

  it("says self-hosted GitLab is not scannable remotely", () => {
    expect(() => env({ ...gl, CI_SERVER_HOST: "git.corp.example", CI_COMMIT_BRANCH: "main" })).toThrow(/rafter secrets/);
  });

  it("reads a Bitbucket Pipelines tag build", () => {
    expect(env({ BITBUCKET_REPO_FULL_NAME: "ws/r", BITBUCKET_TAG: "v1" })).toMatchObject({
      repo: "ws/r", branch: "v1", provider: "bitbucket", repo_url: "https://bitbucket.org/ws/r",
    });
  });

  it("keeps the whole GitLab path and knows gitea.com", () => {
    expect(parseRemote("git@gitlab.com:g/sub/proj.git")).toBe("g/sub/proj");
    expect(parseRemote("https://gitea.com/o/r.git")).toBe("o/r");
  });
});
