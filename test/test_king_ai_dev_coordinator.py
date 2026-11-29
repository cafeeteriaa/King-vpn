import tempfile,unittest
from pathlib import Path
from tools.king_ai_dev.models import new_task
from tools.king_ai_dev.queue import TaskQueue
from tools.king_ai_dev.coordinator import Coordinator
from tools.king_ai_dev.policy import authorize_provider,authorize_model,authorize_path
from tools.king_ai_dev.providers import provider_status
from tools.king_ai_dev.reviews import Review,review_gate
class CoordinatorTests(unittest.TestCase):
 def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.db=Path(self.tmp.name)/"q.sqlite3";self.q=TaskQueue(self.db)
 def tearDown(self):self.tmp.cleanup()
 def test_dependency_waits_for_parent(self):
  self.q.enqueue(new_task("a","research","research",{}));self.q.enqueue(new_task("b","code","implementation",{},("a",)))
  self.assertEqual(self.q.claim("w").id,"a");self.assertIsNone(self.q.claim("w"));self.q.finish("a",{"ok":True});self.assertEqual(self.q.claim("w").id,"b")
 def test_retry_is_bounded(self):
  self.q.enqueue(new_task("a","research","research",{},max_attempts=1));self.q.claim("w");self.q.fail("a","failed");self.assertEqual(self.q.status()[0]["state"],"failed")
 def test_queue_persists(self):
  self.q.enqueue(new_task("persist","persist","research",{}));self.assertEqual(TaskQueue(self.db).status()[0]["id"],"persist")
 def test_key_authorizes_existing_account_usage(self):
  for p in ("openai","anthropic","gemini","deepseek","xai","moonshot"):self.assertTrue(authorize_provider(p,api_key_present=True,account_usage_authorized=True).allowed)
  self.assertFalse(authorize_provider("openai",api_key_present=False).allowed);self.assertFalse(authorize_provider("unknown",api_key_present=True,account_usage_authorized=True).allowed)
 def test_purchase_never_authorized_by_key(self):
  self.assertFalse(authorize_provider("openai",api_key_present=True,account_usage_authorized=True,purchase_requested=True).allowed)
 def test_paid_or_unknown_price_uses_keyed_account_policy(self):
  self.assertTrue(authorize_model("deepseek","deepseek-chat","0.001",False,api_key_present=True,account_usage_authorized=True).allowed)
  self.assertTrue(authorize_model("gemini","gemini-model",None,None,api_key_present=True,account_usage_authorized=True).allowed)
  self.assertFalse(authorize_model("gemini","gemini-model").allowed)
 def test_android_is_local_provider(self):
  self.assertTrue(authorize_provider("android_llama_cpp").allowed)
  ids={p["id"] for p in provider_status()};self.assertIn("android_llama_cpp",ids);self.assertNotIn("ollama_local",ids)
 def test_online_catalog(self):
  ids={p["id"] for p in provider_status()};self.assertTrue({"openai","anthropic","gemini","deepseek","xai","moonshot","groq","openrouter"}.issubset(ids))
 def test_path_scope(self):
  self.assertTrue(authorize_path("tools/king_ai_dev/queue.py"));self.assertTrue(authorize_path("docs/engineering/x.md"))
  self.assertFalse(authorize_path("android_src/KingVpnService.java"));self.assertFalse(authorize_path("pubspec.yaml"));self.assertFalse(authorize_path("../secret"))
 def test_three_distinct_reviews(self):
  r=[Review("a","architecture",True,"diff"),Review("b","security",True,"scan"),Review("c","regression",True,"tests")]
  self.assertTrue(review_gate(r)[0]);self.assertFalse(review_gate(r+[r[0]])[0]);self.assertFalse(review_gate(r[:2])[0])
 def test_plan_pipeline(self):
  c=Coordinator(self.db);ids=c.plan_engineering_task("vpn-1","VPN audit","audit scanner");self.assertEqual(len(ids),7);self.assertEqual(len(c.queue.status()),7)
if __name__=="__main__":unittest.main()
