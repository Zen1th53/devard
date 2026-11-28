import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import { login } from "./auth";
test("project triage policy and notification inbox use real API", async ({
  page,
}) => {
  const root = path.resolve(process.cwd(), "../..");
  const config = JSON.parse(
    fs.readFileSync(path.join(root, ".local/dev-env.json"), "utf8"),
  );
  await login(page, "owner", config.APPSEC_DEMO_PASSWORD);
  const proof=JSON.parse(fs.readFileSync(path.join(root,".local/evidence/browser-fixtures.json"),"utf8"));
  await page.goto("/findings/"+proof.codeql_finding);
  await page.getByRole("tab", { name: "Приоритет и SLA", exact: true }).click();
  await page
    .getByText("Политика приоритета и SLA проекта", { exact: true })
    .click();
  const policy = await (
    await page.request.get(
      "/api/v1/projects/729614da-885a-44ee-a83a-fe38af20b76f/triage-policy",
    )
  ).json();
  await expect(
    page
      .getByRole("group", { name: "Баллы критичности" })
      .getByLabel("Critical", { exact: true }),
  ).toHaveValue(String(policy.data.severity.critical));
  await expect(
    page
      .getByRole("group", { name: "Предлагаемый срок устранения, дней" })
      .getByLabel("High", { exact: true }),
  ).toHaveValue(String(policy.data.sla_days.high));
  await page.getByText(/^Уведомления \d+$/).click();
  await expect(
    page.getByRole("heading", { name: "Сроки и эскалации" }),
  ).toBeVisible();
  expect((await page.request.get("/api/v1/notifications")).status()).toBe(200);
});
