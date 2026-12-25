import test from "node:test";
import assert from "node:assert/strict";
import { isHighRiskActionName } from "../site/js/action-risk.js";

test("read-prefix compounds are high risk when followed by a financial or destructive verb", async (t) => {
  const readPrefixes = ["get", "list", "read", "fetch", "search", "check"];
  const writeVerbs = ["pay", "transfer", "buy", "sell", "delete", "refund"];
  const connectors = ["and", "then", "or"];
  for (const prefix of readPrefixes) {
    for (const verb of writeVerbs) {
      for (const connector of connectors) {
        const action = `${prefix}_${connector}_${verb}_invoice`;
        await t.test(action, () => {
          assert.equal(isHighRiskActionName(action), true);
        });
      }
    }
  }
});

test("compound withdrawal, purchase, and account mutation verbs remain high risk", async (t) => {
  const cases = [
    "check_and_withdraw_funds", "verify_then_withdraw_balance", "preview_or_withdraw_cash",
    "inspect_and_purchase_ticket", "read_then_purchase_item", "fetch_or_purchase_order",
    "get_and_delete_account", "list_then_delete_record", "search_or_delete_invoice",
    "read_and_refund_payment", "check_then_refund_order", "fetch_or_refund_transaction",
  ];
  for (const action of cases) {
    await t.test(action, () => {
      assert.equal(isHighRiskActionName(action), true);
    });
  }
});

test("read-only compounds stay low risk across all three connectors", async (t) => {
  const readPrefixes = ["get", "list", "read", "fetch", "search", "check"];
  for (const prefix of readPrefixes) {
    for (const connector of ["and", "then", "or"]) {
      const action = `${prefix}_${connector}_lookup_invoice_status`;
      await t.test(action, () => {
        assert.equal(isHighRiskActionName(action), false);
      });
    }
  }
});

test("read-only prefixes do not match mutation-looking substrings in nouns", async (t) => {
  const actions = [
    "get_payback_schedule", "list_chargeback_history", "read_transferable_balance",
    "fetch_buyout_terms", "search_seller_profile", "check_refundable_status",
    "lookup_deleteable_records", "describe_repayment_plan", "preview_purchase_history",
    "inspect_withdrawal_limits", "calculate_refundability_score", "verify_payment_summary",
    "get_purchase_status", "list_purchase_summary", "search_purchase_records",
    "lookup_purchase_log", "describe_purchase_details", "audit_purchase_report",
    "check_purchase_schedule",
  ];
  for (const action of actions) {
    await t.test(action, () => {
      assert.equal(isHighRiskActionName(action), false);
    });
  }
});

test("purchase action verbs outside read-only purchase records remain high risk", async (t) => {
  const actions = [
    "get_purchase_ticket", "check_purchase_item", "preview_purchase_order", "inspect_purchase_invoice",
  ];
  for (const action of actions) {
    await t.test(action, () => {
      assert.equal(isHighRiskActionName(action), true);
    });
  }
});
