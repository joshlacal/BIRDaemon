use super::*;

pub(crate) struct ReplyJob {
    pub message: Message,
    pub group: String,
    pub generation: i64,
    pub device: String,
    pub prepared: Option<Vec<u8>>,
    pub response: Option<String>,
}

impl SqliteStorage {
    pub(crate) fn initialize_reply_tracking(
        &self,
        device: &str,
        auth_generation: i64,
    ) -> anyhow::Result<()> {
        // Existing installations without an SDK cursor start at their first verified
        // snapshot. Rooms admitted after installation can consume their complete ledger.
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let updated=tx.execute("INSERT INTO bot_accounts(owner,device,auth_generation) VALUES(?1,?2,?3)
            ON CONFLICT(owner) DO UPDATE SET device=excluded.device,auth_generation=excluded.auth_generation
            WHERE device!=excluded.device OR auth_generation!=excluded.auth_generation",(&self.owner_did,device,auth_generation))?;
        if updated == 1 {
            tx.execute("DELETE FROM bot_cursors WHERE owner=?1", [&self.owner_did])?;
            tx.execute("INSERT INTO bot_cursors(owner,room,seq) SELECT user_did,conversation_id,NULL FROM conversations WHERE user_did=?1", [&self.owner_did])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn retain_accepted_welcome(
        &self,
        room: &str,
        recovery: &str,
        group: &str,
        generation: i64,
        version: i64,
    ) -> anyhow::Result<()> {
        let rows=self.conn.lock().unwrap().execute("INSERT INTO bot_accepted_welcomes(owner,device,auth_generation,room,recovery,group_id,generation,version) SELECT owner,device,auth_generation,?2,?3,?4,?5,?6 FROM bot_accounts WHERE owner=?1 ON CONFLICT(owner,device,auth_generation,room) DO UPDATE SET recovery=excluded.recovery,group_id=excluded.group_id,generation=excluded.generation,version=excluded.version",(&self.owner_did,room,recovery,group,generation,version))?;
        anyhow::ensure!(rows == 1, "missing admitted bot device");
        Ok(())
    }
    pub(crate) fn accepted_welcomes(&self) -> anyhow::Result<Vec<(String, String)>> {
        let conn = self.conn.lock().unwrap();
        let mut q=conn.prepare("SELECT w.room,w.recovery FROM bot_accepted_welcomes w JOIN bot_accounts a USING(owner,device,auth_generation) WHERE owner=?1")?;
        let rows = q
            .query_map([&self.owner_did], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }
    pub(crate) fn finish_welcome(&self, room: &str, recovery: &str) -> anyhow::Result<()> {
        self.conn.lock().unwrap().execute("DELETE FROM bot_accepted_welcomes WHERE owner=?1 AND room=?2 AND recovery=?3 AND (device,auth_generation)=(SELECT device,auth_generation FROM bot_accounts WHERE owner=?1)",(&self.owner_did,room,recovery))?;
        self.access.lock().unwrap().remove(recovery);
        Ok(())
    }
    pub(crate) fn set_access(&self, recovery: &str, access: Access) {
        self.access
            .lock()
            .unwrap()
            .insert(recovery.to_owned(), access);
    }
    pub(crate) fn access(&self, recovery: &str) -> Option<Access> {
        self.access.lock().unwrap().get(recovery).copied()
    }

    pub(crate) fn unseeded_reply_rooms(&self) -> anyhow::Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut q = conn.prepare("SELECT room FROM bot_cursors WHERE owner=?1 AND seq IS NULL")?;
        let rooms = q
            .query_map([&self.owner_did], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rooms)
    }

    pub(crate) fn reply_cursor(
        &self,
        room: &str,
        prior: Option<u64>,
        head: u64,
    ) -> anyhow::Result<u64> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT OR IGNORE INTO bot_cursors(owner,room,seq) VALUES(?1,?2,0)",
            (&self.owner_did, room),
        )?;
        tx.execute(
            "UPDATE bot_cursors SET seq=?3 WHERE owner=?1 AND room=?2 AND seq IS NULL",
            (&self.owner_did, room, prior.unwrap_or(head)),
        )?;
        let seq = tx.query_row(
            "SELECT seq FROM bot_cursors WHERE owner=?1 AND room=?2",
            (&self.owner_did, room),
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(seq)
    }

    pub(crate) fn advance_reply_cursor(&self, room: &str, seq: u64) -> anyhow::Result<()> {
        self.conn.lock().unwrap().execute(
            "UPDATE bot_cursors SET seq=MAX(seq,?3) WHERE owner=?1 AND room=?2",
            (&self.owner_did, room, seq),
        )?;
        Ok(())
    }

    pub(crate) fn ready_replies(&self) -> anyhow::Result<Vec<ReplyJob>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT m.id,m.source_conversation_id,m.sender_did,m.text,m.timestamp,m.epoch,m.sequence_number,m.is_own,m.delivery_status_json,m.payload_json,j.prepared,j.response,c.group_id,c.lifecycle_generation,a.device
            FROM bot_replies j JOIN messages m ON j.owner=m.owner_did AND j.incoming=m.id
            JOIN conversations c ON c.user_did=j.owner AND c.conversation_id=m.conversation_id
            JOIN bot_accounts a ON a.owner=j.owner AND a.device=j.device AND a.auth_generation=j.auth_generation
            WHERE j.owner=?1 AND j.done=0 AND c.group_id=j.group_id AND (c.lifecycle_generation=j.generation OR (j.generation IS NULL AND c.join_method='Welcome' AND c.reset_generation_high_water IS NULL)) AND c.state IN ('Active','Initializing') AND c.needs_rejoin=0 AND c.reset_pending=0 AND c.quarantine_reason_tag IS NULL AND c.lifecycle_generation IS NOT NULL
            ORDER BY m.timestamp,m.sequence_number,m.id")?;
        let jobs = stmt
            .query_map([&self.owner_did], |r| {
                Ok(ReplyJob {
                    message: Self::row_to_message(r)?,
                    prepared: r.get(10)?,
                    response: r.get(11)?,
                    group: r.get(12)?,
                    generation: r.get(13)?,
                    device: r.get(14)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(jobs)
    }

    pub(crate) fn record_response(&self, incoming: &str, response: &str) -> anyhow::Result<()> {
        self.conn.lock().unwrap().execute("UPDATE bot_replies SET response=?3 WHERE owner=?1 AND incoming=?2 AND response IS NULL", (&self.owner_did,incoming,response))?;
        Ok(())
    }

    pub(crate) fn record_prepared(
        &self,
        incoming: &str,
        room: &str,
        body: &[u8],
    ) -> anyhow::Result<()> {
        let value: serde_json::Value = serde_json::from_slice(body)?;
        let signed = &value["signedRequest"]["body"];
        anyhow::ensure!(
            signed["actorDid"] == self.owner_did && signed["prior"]["conversationId"] == room,
            "signed reply scope changed"
        );
        let id = signed["messageId"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing signed reply ID"))?;
        anyhow::ensure!(self.conn.lock().unwrap().execute("UPDATE bot_replies SET prepared=?3,outgoing=?4 WHERE owner=?1 AND incoming=?2 AND done=0 AND (prepared IS NULL OR prepared=?3)", (&self.owner_did,incoming,body,id))?==1,"a different signed reply is already pending");
        Ok(())
    }

    pub(crate) fn clear_refused(&self, incoming: &str, body: &[u8]) -> anyhow::Result<()> {
        self.conn.lock().unwrap().execute("UPDATE bot_replies SET prepared=NULL,outgoing=NULL WHERE owner=?1 AND incoming=?2 AND prepared=?3 AND done=0",(&self.owner_did,incoming,body))?;
        Ok(())
    }

    pub(crate) fn finish_reply(&self, id: &str) -> anyhow::Result<()> {
        self.conn.lock().unwrap().execute("UPDATE bot_replies SET done=1,prepared=NULL,response=NULL WHERE owner=?1 AND incoming=?2",(&self.owner_did,id))?;
        Ok(())
    }
}
