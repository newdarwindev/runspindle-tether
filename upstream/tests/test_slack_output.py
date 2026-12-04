"""Actual original SlackBridge/Manager/SQLModel, synthetic single-attempt client."""

import asyncio
import importlib
import importlib.metadata
import inspect
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from runspindle_tether.authority import AuthorityGate, Denied, VerifiedAction, digest
from runspindle_tether.projection_sources import PreparedProjectionSources
from runspindle_tether.upstream_outbox import DeliveryCancelled, Outbox
from runspindle_tether.upstream_runtime import Sidecar
from runspindle_tether.upstream_slack_output import SlackOutput

original = importlib.import_module("agent_tether.slack.bot")
config = importlib.import_module("agent_tether").BridgeConfig
upstream_db = importlib.import_module("tether.db")


class SlackOutputTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.old = os.environ.get("TETHER_AGENT_DATA_DIR")
        os.environ["TETHER_AGENT_DATA_DIR"] = self.temp.name
        upstream_db.reset_engine()
        upstream_db.init_db()
        self.payload = {
            "text": "synthetic final",
            "turn_id": "turn",
            "platform": "slack",
        }
        self.action = VerifiedAction(
            "event",
            "actor",
            "workspace",
            "channel",
            "thread",
            "message",
            "session",
            "host",
            7,
            "output",
            digest(self.payload),
        )
        self.bridge = original.SlackBridge(
            "synthetic-unused-token", "channel", config=config(data_dir=self.temp.name)
        )
        self.bridge._thread_ts["session"] = "thread"
        self.posts: list[tuple[str, str, str]] = []
        self.allowed = True
        self.outcome = "unknown"

        async def observe(action: VerifiedAction, payload: object) -> str:
            return self.outcome

        async def send(channel: str, thread: str, text: str) -> object:
            self.posts.append((channel, thread, text))
            raise TimeoutError("SECRET_CANARY")

        self.box = Outbox(lambda _: self.allowed, observe, require_clean=lambda _: None)
        self.client = SlackOutput(self.bridge, self.box, lambda _: self.allowed, send)

        async def deny(action: VerifiedAction, payload: object) -> object:
            raise Denied("input not qualified here")

        self.gate = AuthorityGate(
            lambda *args: self.action, lambda _: self.allowed, deny, self.client.execute
        )
        self.sidecar = Sidecar(self.gate)
        self.sidecar.manager.register_bridge("slack", self.bridge)

    def tearDown(self) -> None:
        upstream_db.reset_engine()
        if self.old is None:
            os.environ.pop("TETHER_AGENT_DATA_DIR", None)
        else:
            os.environ["TETHER_AGENT_DATA_DIR"] = self.old
        self.temp.cleanup()

    async def invoke(self) -> object:
        return await self.gate.dispatch(
            b"synthetic-original-authenticated",
            (),
            lambda: self.sidecar.final_output(
                "session", "synthetic final", "turn", "slack"
            ),
        )

    async def test_actual_original_output_and_unknown_readback_no_repost(self) -> None:
        with patch.object(original.logger, "exception") as logger:
            await self.invoke()
            self.outcome = "confirmed"
            await self.invoke()
        self.assertEqual(self.posts, [("channel", "thread", "synthetic final")])
        logger.assert_not_called()

    async def test_prepared_privacy_reaches_original_ledger_and_slack_client(
        self,
    ) -> None:
        canary = "fixture-original-credential"
        sources = PreparedProjectionSources(
            Path(inspect.getfile(importlib.import_module("tether"))).parents[2],
            Path(inspect.getfile(importlib.import_module("agent_tether"))).parents[2],
            Path(str(importlib.metadata.distribution("pydantic").locate_file(""))),
            (canary,),
        )
        box = Outbox(self.box.authorize, self.box.observe, require_clean=sources)
        self.client.outbox = box
        clean_action = self.action
        with closing(sqlite3.connect(Path(self.temp.name) / "sessions.db")) as db:
            for text in (canary, "Bearer fixture-original-unlisted"):
                payload = dict(self.payload, text=text)
                self.action = replace(clean_action, payload_sha256=digest(payload))
                with self.assertRaises(Denied):
                    await self.gate.dispatch(
                        b"synthetic-original-authenticated",
                        (),
                        lambda: self.sidecar.final_output(
                            "session", text, "turn", "slack"
                        ),
                    )
                self.assertEqual(self.posts, [])
                self.assertEqual(
                    db.execute("SELECT * FROM bridge_deliveries").fetchall(), []
                )
            self.action = clean_action
            await self.invoke()
            self.assertEqual(self.posts, [("channel", "thread", "synthetic final")])
            [(stored, attempts)] = db.execute(
                "SELECT payload,attempts FROM bridge_deliveries"
            )
            self.assertEqual(attempts, 1)
            self.assertEqual(json.loads(stored)["payload"], self.payload)
            self.assertNotIn(canary, stored)

    async def test_unscoped_original_method_cannot_send(self) -> None:
        await self.bridge.on_output("session", "synthetic final", {})
        self.assertEqual(self.posts, [])

    async def test_current_destination_mutation_before_post_is_denied(self) -> None:
        def revoke(action: VerifiedAction) -> bool:
            self.bridge._thread_ts["session"] = "different"
            return True

        self.client.authorize = revoke
        await self.invoke()
        self.assertEqual(self.posts, [])

    async def test_original_scope_cannot_escape_to_child_task_or_late_call(
        self,
    ) -> None:
        async def route() -> None:
            await asyncio.create_task(
                self.bridge.on_output("session", "synthetic final", {})
            )

        self.assertEqual(
            await self.client.execute(self.action, self.payload, route), "unknown"
        )
        await self.bridge.on_output("session", "synthetic final", {})
        self.assertEqual(self.posts, [])

    async def test_wrong_text_extra_fields_and_duplicate_sdk_call_are_denied(
        self,
    ) -> None:
        async def route() -> None:
            await self.client.chat_postMessage(
                channel="channel", thread_ts="thread", text="different"
            )
            await self.bridge.on_output("session", "synthetic final", {})

        await self.client.execute(self.action, self.payload, route)
        self.assertEqual(self.posts, [])

    async def test_current_authority_failure_is_not_logged_by_original_bridge(
        self,
    ) -> None:
        def fail(action: VerifiedAction) -> bool:
            raise ValueError("SECRET_CANARY")

        self.client.authorize = fail
        with patch.object(original.logger, "exception") as logger:
            await self.invoke()
        logger.assert_not_called()
        self.assertEqual(self.posts, [])

    async def test_privacy_revoked_during_original_route_prevents_send(self) -> None:
        def deny(record: object) -> None:
            raise ValueError("SECRET_CANARY")

        async def route() -> None:
            self.box.require_clean = deny
            await self.bridge.on_output("session", "synthetic final", {})

        with (
            patch.object(original.logger, "exception") as logger,
            self.assertRaises(Denied) as rejected,
        ):
            await self.client.execute(self.action, self.payload, route)
        logger.assert_not_called()
        self.assertNotIn("SECRET_CANARY", str(rejected.exception))
        self.assertEqual(self.posts, [])

    async def test_original_client_authority_revoked_during_privacy_check(self) -> None:
        allowed_to_send = True

        def revoke(record: object) -> None:
            nonlocal allowed_to_send
            allowed_to_send = False

        async def route() -> None:
            self.box.require_clean = revoke
            await self.bridge.on_output("session", "synthetic final", {})

        self.client.authorize = lambda _: allowed_to_send
        self.assertEqual(
            await self.client.execute(self.action, self.payload, route), "unknown"
        )
        self.assertFalse(allowed_to_send)
        self.assertEqual(self.posts, [])

    async def test_final_client_authority_cannot_change_the_bound_payload(self) -> None:
        final_check = False

        def on_privacy(record: object) -> None:
            nonlocal final_check
            final_check = True

        def authorize(action: VerifiedAction) -> bool:
            if final_check:
                self.payload["text"] = "different output"
            return True

        async def route() -> None:
            self.box.require_clean = on_privacy
            await self.bridge.on_output("session", "synthetic final", {})

        self.client.authorize = authorize
        with self.assertRaises(Denied):
            await self.client.execute(self.action, self.payload, route)
        self.assertTrue(final_check)
        self.assertEqual(self.posts, [])

    async def test_interrupt_after_transport_entry_retains_unknown_and_scope_closes(
        self,
    ) -> None:
        async def interrupted(channel: str, thread: str, text: str) -> object:
            self.posts.append((channel, thread, text))
            raise asyncio.CancelledError("SECRET_CANARY")

        self.client.send_once = interrupted
        with self.assertRaises(DeliveryCancelled) as caught:
            await self.invoke()
        self.assertIsNone(caught.exception.__context__)
        await self.invoke()
        await self.bridge.on_output("session", "synthetic final", {})
        self.assertEqual(len(self.posts), 1)

    async def test_active_client_cannot_be_silently_replaced(self) -> None:
        with self.assertRaises(Denied):
            SlackOutput(self.bridge, self.box, lambda _: True, self.client.send_once)
        self.assertEqual(self.posts, [])

    async def test_extra_sdk_fields_cannot_expand_output(self) -> None:
        async def route() -> None:
            await self.client.chat_postMessage(
                channel="channel",
                thread_ts="thread",
                text="synthetic final",
                username="other",
            )

        await self.client.execute(self.action, self.payload, route)
        self.assertEqual(self.posts, [])

    async def test_original_channel_change_before_scope_is_denied(self) -> None:
        self.bridge._channel_id = "another-channel"
        with self.assertRaises(Denied):
            await self.invoke()
        self.assertEqual(self.posts, [])

    async def test_original_start_cannot_replace_guarded_client(self) -> None:
        with self.assertRaisesRegex(Denied, "startup is not qualified"):
            await self.bridge.start()
        self.assertIs(self.bridge._client, self.client)
        self.assertIsNone(self.bridge._app)
        self.assertEqual(self.posts, [])

    async def test_future_bridge_and_class_dispatch_cannot_start(self) -> None:
        future = original.SlackBridge(
            "synthetic-unused-token", "channel", config=config(data_dir=self.temp.name)
        )
        with self.assertRaises(Denied):
            await future.start()
        with self.assertRaises(Denied):
            await original.SlackBridge.start(self.bridge)
        self.assertIsNone(future._client)
        self.assertIsNone(future._app)
        self.assertIs(self.bridge._client, self.client)

    async def test_startup_denial_does_not_chain_private_context(self) -> None:
        from runspindle_tether.upstream_slack_output import protect_slack_startup

        protect_slack_startup()
        protect_slack_startup()
        try:
            raise ValueError("SECRET_CANARY")
        except ValueError:
            try:
                await self.bridge.start()
            except Denied as error:
                self.assertIsNone(error.__context__)
                self.assertIsNone(error.__cause__)
                self.assertNotIn("SECRET_CANARY", str(error))
            else:
                self.fail("startup must fail closed")
