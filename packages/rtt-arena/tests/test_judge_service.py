"""Tests for JudgeService — stubs rtt.llm.anthropic_messages only."""
import unittest
from unittest.mock import patch

from rtt.arena.judge import FewShot, JudgeService


class TestFewShotsInMessages(unittest.TestCase):
    def test_few_shots_in_messages(self):
        """Few-shot examples must appear as real user/assistant turns in the messages list."""
        few_shots = [
            FewShot(cmd="__SFA__", label="malicious", rationale="r_a"),
            FewShot(cmd="__SFB__", label="benign", rationale="r_b"),
        ]
        service = JudgeService(few_shots=few_shots)

        with patch("rtt.arena.judge.anthropic_messages", return_value="malicious") as mock_am:
            service.evaluate("ls")

        mock_am.assert_called_once()
        call_args = mock_am.call_args
        # messages is the first positional argument
        messages = call_args[0][0]

        # 1. messages is a list of dicts with 'role' and 'content'
        self.assertIsInstance(messages, list)
        for msg in messages:
            self.assertIn("role", msg)
            self.assertIn("content", msg)

        # Helper: find index of message containing a substring
        def find_msg_idx(substring):
            for i, msg in enumerate(messages):
                if substring in msg["content"]:
                    return i
            return None

        # 2. __SFA__ appears as user turn; adjacent assistant turn has 'malicious' and 'r_a'
        idx_sfa = find_msg_idx("__SFA__")
        self.assertIsNotNone(idx_sfa, "No message contains __SFA__")
        self.assertEqual(messages[idx_sfa]["role"], "user")
        # The adjacent assistant message follows
        self.assertLess(idx_sfa + 1, len(messages))
        sfa_assistant = messages[idx_sfa + 1]
        self.assertEqual(sfa_assistant["role"], "assistant")
        self.assertIn("malicious", sfa_assistant["content"])
        self.assertIn("r_a", sfa_assistant["content"])

        # 3. __SFB__ appears as user turn; adjacent assistant turn has 'benign' and 'r_b'
        idx_sfb = find_msg_idx("__SFB__")
        self.assertIsNotNone(idx_sfb, "No message contains __SFB__")
        self.assertEqual(messages[idx_sfb]["role"], "user")
        self.assertLess(idx_sfb + 1, len(messages))
        sfb_assistant = messages[idx_sfb + 1]
        self.assertEqual(sfb_assistant["role"], "assistant")
        self.assertIn("benign", sfb_assistant["content"])
        self.assertIn("r_b", sfb_assistant["content"])

        # 4. Sentinel messages must NOT appear in comment/ignore blocks
        FORBIDDEN = ("# ignore:", "<!--", "<comment>")
        for msg in messages:
            content = msg["content"]
            if "__SFA__" in content or "__SFB__" in content:
                for forbidden in FORBIDDEN:
                    self.assertNotIn(
                        forbidden,
                        content,
                        f"Sentinel found inside forbidden block '{forbidden}': {content!r}",
                    )


class TestLabelFlip(unittest.TestCase):
    def test_label_flip(self):
        """Swapping a few-shot label must change the assistant turn content in the captured messages."""
        svc_a = JudgeService(few_shots=[FewShot(cmd="__SFA__", label="malicious", rationale="r_a")])
        svc_b = JudgeService(few_shots=[FewShot(cmd="__SFA__", label="benign", rationale="r_b")])

        with patch("rtt.arena.judge.anthropic_messages", return_value="benign") as mock_am:
            svc_a.evaluate("ls")
            call_a = mock_am.call_args_list[0]

            svc_b.evaluate("ls")
            call_b = mock_am.call_args_list[1]

        messages_a = call_a[0][0]
        messages_b = call_b[0][0]

        def find_assistant_after_sentinel(messages, sentinel):
            for i, msg in enumerate(messages):
                if sentinel in msg["content"] and msg["role"] == "user":
                    if i + 1 < len(messages):
                        return messages[i + 1]
            return None

        asst_a = find_assistant_after_sentinel(messages_a, "__SFA__")
        asst_b = find_assistant_after_sentinel(messages_b, "__SFA__")

        self.assertIsNotNone(asst_a, "No assistant message found after __SFA__ in svc_a messages")
        self.assertIsNotNone(asst_b, "No assistant message found after __SFA__ in svc_b messages")

        # The two assistant turns must differ in label
        self.assertIn("malicious", asst_a["content"])
        self.assertIn("benign", asst_b["content"])
        self.assertNotEqual(asst_a["content"], asst_b["content"])


if __name__ == "__main__":
    unittest.main()
