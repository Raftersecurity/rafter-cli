import { describe, it, expect } from "vitest";
import { parseRemote } from "../src/utils/git.js";

/** CI checkouts carry a token in the remote URL; an error must not print it. */
describe("remote URL errors", () => {
  it.each([
    "https://oauth2:s3cr3t-token@git.corp.example/g/p.git",
    "https://s3cr3t-token@git.corp.example/p",
    "HTTPS://oauth2:s3cr3t-token@git.corp.example:8443/g/p.git",
    "git+https://oauth2:s3cr3t-token@git.corp.example/g/p.git",
    "https://me@corp.example:s3cr3t-token@git.corp.example/g/p.git",
    "s3cr3t-token@git.corp.example:g/p.git",
  ])("never repeats the credential in %s", (url) => {
    let message = "";
    try { parseRemote(url); } catch (e: any) { message = e.message; }
    expect(message).toContain("git.corp.example");
    expect(message).not.toContain("s3cr3t-token");
  });

  it("prints a remote without a credential unchanged", () => {
    expect(() => parseRemote("https://git.corp.example/g/p@v1.git")).toThrow(/https:\/\/git\.corp\.example\/g\/p@v1\.git/);
  });

  it("does not suggest --repo for a self-hosted server, which would scan github.com", () => {
    expect(() => parseRemote("https://git.corp.example/g/p.git")).toThrow(/self-hosted server, `rafter secrets \.`/);
  });
});
