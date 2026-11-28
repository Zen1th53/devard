import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import { login } from "./auth";
test("recorded GitLab source line opens verified commit attribution", async ({
  page,
}) => {
  const root = path.resolve(process.cwd(), "../..");
  const proofPath = path.join(root, ".local/evidence/git-line-history.json");
  test.skip(
    !fs.existsSync(proofPath),
    "Run local GitLab history acceptance first",
  );
  const proof = JSON.parse(fs.readFileSync(proofPath, "utf8"));
  const config = JSON.parse(
    fs.readFileSync(path.join(root, ".local/dev-env.json"), "utf8"),
  );
  await login(page, "owner", config.APPSEC_DEMO_PASSWORD);
  await page.goto("/findings/" + proof.finding_id);
  const button = page
    .locator('[data-snapshot-id="' + proof.snapshot_id + '"]')
    .getByRole("button", {
      name: "Проверить историю строки в Git",
      exact: true,
    })
    .first();
  await button.click();
  await expect(
    page
      .getByText("Последнее изменение строки по истории GitLab", {
        exact: true,
      })
      .first(),
  ).toBeVisible();
  await expect(
    page
      .getByRole("link", { name: new RegExp(proof.result.commits[0].sha) })
      .first(),
  ).toHaveAttribute("href", proof.result.commits[0].url);
  await expect(
    page
      .getByText(
        "Изменение строки и первое наблюдение сканером не доказывают момент внесения дефекта.",
        { exact: false },
      )
      .first(),
  ).toBeVisible();
});
