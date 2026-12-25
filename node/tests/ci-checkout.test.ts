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

  describe("a repository other than the job's", () => {
    const realEvent = (head: string) => {
      const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "rafter-ev-")), "event.json");
      fs.writeFileSync(file, JSON.stringify({
        pull_request: { head: { repo: { full_name: head } }, base: { repo: { full_name: "o/r" } } },
      }));
      return file;
    };
    const pull = (head: string) => ({
      ...gh, GITHUB_REF_NAME: "12/merge", GITHUB_HEAD_REF: "feat", GITHUB_EVENT_PATH: realEvent(head),
    });
    const circle = {
      CIRCLECI: "true", CIRCLE_BRANCH: "feat", CIRCLE_PR_NUMBER: "7",
      CIRCLE_PROJECT_USERNAME: "o", CIRCLE_PROJECT_REPONAME: "r",
    };
    const corp = { GITLAB_CI: "true", CI_SERVER_HOST: "git.corp.example", CI_PROJECT_PATH: "o/r", CI_COMMIT_BRANCH: "feat" };

    it.each<[string, Record<string, string>, string | undefined, string]>([
      ["--repo in a same-repository pull request", pull("o/r"), "x/y", "x/y"],
      ["--repo in a fork's pull request", pull("stranger/r"), "x/y", "x/y"],
      ["--repo naming the fork itself", pull("stranger/r"), "stranger/r", "stranger/r"],
      ["GITHUB_REPOSITORY in a same-repository pull request", { ...pull("o/r"), GITHUB_REPOSITORY: "x/y" }, undefined, "x/y"],
      ["GITHUB_REPOSITORY in a fork's pull request", { ...pull("stranger/r"), GITHUB_REPOSITORY: "x/y" }, undefined, "x/y"],
      ["--repo in a CircleCI fork build", circle, "x/y", "x/y"],
      ["CI_REPOSITORY in a CircleCI fork build", { ...circle, CI_REPOSITORY: "x/y" }, undefined, "x/y"],
      ["--repo on a self-hosted GitLab", corp, "x/y", "x/y"],
      ["CI_REPOSITORY on a self-hosted GitLab", { ...corp, CI_REPOSITORY: "x/y" }, undefined, "x/y"],
      ["the same repository in other letter case", pull("O/R"), undefined, "o/r"],
    ])("%s is scanned", (_name, vars, repo, want) => {
      for (const [k, v] of Object.entries(vars)) vi.stubEnv(k, v);
      expect(detectRepo({ repo, quiet: true })).toMatchObject({ repo: want, branch: "feat" });
    });

    it.each<[string, Record<string, string>, string | undefined]>([
      ["a fork's pull request", pull("stranger/r"), undefined],
      ["a fork's pull request with --repo naming the job's repository", pull("stranger/r"), "O/r"],
      ["a CircleCI fork build", circle, undefined],
      ["a CircleCI fork build with --repo naming the job's repository", circle, "o/r"],
    ])("%s is still refused", (_name, vars, repo) => {
      for (const [k, v] of Object.entries(vars)) vi.stubEnv(k, v);
      expect(() => detectRepo({ repo, quiet: true })).toThrow(/comes from a fork/);
    });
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
