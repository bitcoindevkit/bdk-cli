use crate::client::BlockchainClient;
use crate::error::BDKCliError as Error;
use bdk_wallet::{
    SignOptions, Wallet,
    bitcoin::{FeeRate, Psbt, Txid, consensus::encode::serialize_hex},
};
use payjoin::bitcoin::TxIn;
use payjoin::persist::{OptionalTransitionOutcome, SessionPersister};
use payjoin::receive::InputPair;
use payjoin::receive::v2::{
    HasReplyableError, Initialized, MaybeInputsOwned, MaybeInputsSeen, Monitor, OutputsUnknown,
    PayjoinProposal, ProvisionalProposal, ReceiveSession, Receiver,
    SessionEvent as ReceiverSessionEvent, SessionOutcome as ReceiverSessionOutcome,
    UncheckedOriginalPayload, WantsFeeRange, WantsInputs, WantsOutputs,
    replay_event_log as replay_receiver_event_log,
};
use payjoin::send::v2::{
    PollingForProposal, SendSession, Sender, SessionEvent as SenderSessionEvent,
    SessionOutcome as SenderSessionOutcome, WithReplyKey,
    replay_event_log as replay_sender_event_log,
};
use payjoin::{HpkePublicKey, ImplementationError, UriExt};
use std::{path::PathBuf, sync::Arc};

use crate::handlers::payjoin::db::{ReceiverPersister, SenderPersister, open_payjoin_db};
use crate::handlers::payjoin::ohttp::RelayManager;

pub mod db;
pub mod ohttp;

/// Coordinates Payjoin receive and send flows.
///
/// The manager owns the wallet, relay manager, and database handles needed to persist session
/// events and resume ongoing Payjoins through [`PayjoinManager::proceed_sender_session`] and
/// [`PayjoinManager::proceed_receiver_session`].
pub(crate) struct PayjoinManager<'a> {
    wallet: &'a mut Wallet,
    relay_manager: RelayManager,
    http_client: reqwest::Client,
    db: Arc<crate::handlers::payjoin::db::Database>,
}

trait StatusText {
    fn status_text(&self) -> &'static str;
}

impl StatusText for SendSession {
    fn status_text(&self) -> &'static str {
        match self {
            SendSession::WithReplyKey(_) | SendSession::PollingForProposal(_) => {
                "Waiting for proposal"
            }
            SendSession::Closed(session_outcome) => match session_outcome {
                SenderSessionOutcome::Failure => "Session failure",
                SenderSessionOutcome::Success(_) => "Session success",
                SenderSessionOutcome::Cancel => "Session cancelled",
            },
        }
    }
}

impl StatusText for ReceiveSession {
    fn status_text(&self) -> &'static str {
        match self {
            ReceiveSession::Initialized(_) => "Waiting for original proposal",
            ReceiveSession::UncheckedOriginalPayload(_)
            | ReceiveSession::MaybeInputsOwned(_)
            | ReceiveSession::MaybeInputsSeen(_)
            | ReceiveSession::OutputsUnknown(_)
            | ReceiveSession::WantsOutputs(_)
            | ReceiveSession::WantsInputs(_)
            | ReceiveSession::WantsFeeRange(_)
            | ReceiveSession::ProvisionalProposal(_) => "Processing original proposal",
            ReceiveSession::PayjoinProposal(_) => "Payjoin proposal sent",
            ReceiveSession::HasReplyableError(_) => {
                "Session failure, waiting to post error response"
            }
            ReceiveSession::Monitor(_) => "Monitoring payjoin proposal",
            ReceiveSession::Closed(session_outcome) => match session_outcome {
                ReceiverSessionOutcome::Failure => "Session failure",
                ReceiverSessionOutcome::Success(_) => {
                    "Session success, Payjoin proposal was broadcasted"
                }
                ReceiverSessionOutcome::Cancel => "Session cancelled",
                ReceiverSessionOutcome::FallbackBroadcasted => "Fallback broadcasted",
                ReceiverSessionOutcome::PayjoinProposalSent => {
                    "Payjoin proposal sent, skipping monitoring as the sender is spending non-SegWit inputs"
                }
            },
        }
    }
}

/// One payjoin session as listed by [`PayjoinManager::history`].
pub(crate) struct SessionHistoryRow {
    pub id: String,
    pub role: &'static str,
    pub status: String,
    /// When the session completed; `None` while it is still active.
    pub completed_at: Option<String>,
}

/// What [`PayjoinManager::resume_payjoins`] did.
pub(crate) enum ResumeOutcome {
    /// `--session_id` was given but matches no active session.
    NoSessionWithId(i64),
    /// There were no active sessions to resume.
    NoSessions,
    /// Every active session was polled once.
    Resumed {
        total: usize,
        completed: usize,
        timed_out: usize,
        failed: usize,
    },
}

impl<'a> PayjoinManager<'a> {
    pub fn new(
        wallet: &'a mut Wallet,
        datadir: Option<PathBuf>,
        wallet_name: &str,
        proxied_client: Option<reqwest::Client>,
        proxy_timeout: Option<std::time::Duration>,
    ) -> Result<Self, Error> {
        let db = open_payjoin_db(datadir, wallet_name)?;
        let http_client = proxied_client.clone().unwrap_or_default();
        let relay_manager = RelayManager::new(proxied_client, proxy_timeout);

        Ok(Self {
            wallet,
            relay_manager,
            http_client,
            db,
        })
    }

    pub async fn receive_payjoin(
        &mut self,
        amount: u64,
        directory: String,
        max_fee_rate: Option<u64>,
        ohttp_relays: Vec<String>,
        blockchain_client: &BlockchainClient,
    ) -> Result<(), Error> {
        let address = self
            .wallet
            .next_unused_address(bdk_wallet::KeychainKind::External);

        let ohttp_relays: Vec<url::Url> = ohttp_relays
            .into_iter()
            .map(|s| url::Url::parse(&s))
            .collect::<Result<_, _>>()
            .map_err(|e| Error::Generic(format!("Failed to parse one or more OHTTP URLs: {e}")))?;

        self.relay_manager.configure(ohttp_relays)?;
        let ohttp_keys = self.relay_manager.fetch_ohttp_keys(&directory).await?;

        let persister = crate::handlers::payjoin::db::ReceiverPersister::new(self.db.clone())?;

        let checked_max_fee_rate = max_fee_rate
            .map(FeeRate::from_sat_per_kwu)
            .unwrap_or(FeeRate::BROADCAST_MIN);

        let receiver =
            payjoin::receive::v2::ReceiverBuilder::new(address.address, directory, ohttp_keys)?
                .with_amount(payjoin::bitcoin::Amount::from_sat(amount))
                .with_max_fee_rate(checked_max_fee_rate)
                .build()
                .save(&persister)
                .map_err(|e| {
                    Error::Generic(format!(
                        "Failed to persister the receiver after initialization: {e}"
                    ))
                })?;

        let pj_uri = receiver.pj_uri();
        println!("Request Payjoin by sharing this Payjoin Uri:");
        println!("{pj_uri}");

        self.proceed_receiver_session(
            ReceiveSession::Initialized(receiver.clone()),
            &persister,
            checked_max_fee_rate,
            blockchain_client,
        )
        .await?;

        Ok(())
    }

    pub async fn send_payjoin(
        &mut self,
        uri: String,
        fee_rate: FeeRate,
        ohttp_relays: Vec<String>,
        blockchain_client: &BlockchainClient,
    ) -> Result<Txid, Error> {
        let uri = payjoin::Uri::try_from(uri)
            .map_err(|e| Error::Generic(format!("Failed parsing to Payjoin URI: {}", e)))?;
        let uri = uri.require_network(self.wallet.network()).map_err(|e| {
            Error::Generic(format!("Failed setting the right network for the URI: {e}"))
        })?;
        let uri = uri
            .check_pj_supported()
            .map_err(|e| Error::Generic(format!("URI does not support Payjoin: {}", e)))?;

        let sats = uri
            .amount
            .ok_or_else(|| Error::Generic("Amount is not specified in the URI.".to_string()))?;

        // Build and sign the original PSBT which pays to the receiver.
        let mut original_psbt = {
            let mut tx_builder = self.wallet.build_tx();
            tx_builder
                .add_recipient(uri.address.script_pubkey(), sats)
                .fee_rate(fee_rate);

            tx_builder.finish()?
        };
        if !self
            .wallet
            .sign(&mut original_psbt, SignOptions::default())?
        {
            return Err(Error::Generic(
                "Failed to sign and finalize the original PSBT.".to_string(),
            ));
        }

        let txid = match uri.extras.pj_param() {
            payjoin::PjParam::V1(_) => {
                let (req, ctx) = payjoin::send::v1::SenderBuilder::new(original_psbt.clone(), uri)
                    .build_recommended(fee_rate)?
                    .create_v1_post_request();

                let response = self.send_payjoin_post_request(req).await?;
                let psbt = ctx.process_response(&response.bytes().await?)?;

                self.process_payjoin_proposal(psbt, blockchain_client)
                    .await?
            }
            payjoin::PjParam::V2(v2_param) => {
                let ohttp_relays: Vec<url::Url> = ohttp_relays
                    .into_iter()
                    .map(|s| url::Url::parse(&s))
                    .collect::<Result<_, _>>()
                    .map_err(|e| {
                        Error::Generic(format!("Failed to parse one or more OHTTP URLs: {e}"))
                    })?;

                self.relay_manager.configure(ohttp_relays)?;
                // Check for existing session with the same receiver pubkey
                let receiver_pubkey = v2_param.receiver_pubkey();
                let existing_session =
                    self.db
                        .get_send_session_ids()?
                        .into_iter()
                        .find_map(|session_id| {
                            let session_receiver_pubkey = self
                                .db
                                .get_send_session_receiver_pk(&session_id)
                                .expect("Receiver pubkey should exist if session id exists");
                            if session_receiver_pubkey == *receiver_pubkey {
                                Some(session_id)
                            } else {
                                None
                            }
                        });

                let (sender_state, persister) = if let Some(session_id) = existing_session {
                    let sender_persister = SenderPersister::from_id(self.db.clone(), session_id);
                    let (send_session, _) =
                        replay_sender_event_log(&sender_persister).map_err(|e| {
                            Error::Generic(format!("Failed to replay sender event log: {e:?}"))
                        })?;
                    println!("Resuming existing sender session");
                    (send_session, sender_persister)
                } else {
                    let persister = {
                        let receiver_pubkey: HpkePublicKey = v2_param.receiver_pubkey().clone();
                        SenderPersister::new(self.db.clone(), receiver_pubkey)?
                    };

                    let sender = payjoin::send::v2::SenderBuilder::new(original_psbt.clone(), uri)
                        .build_recommended(fee_rate)?
                        .save(&persister)
                        .map_err(|e| {
                            Error::Generic(format!(
                                "Failed to save the Payjoin v2 sender in the persister: {e}"
                            ))
                        })?;

                    (SendSession::WithReplyKey(sender), persister)
                };

                self.proceed_sender_session(sender_state, &persister, blockchain_client)
                    .await?
            }
            _ => {
                unimplemented!("Payjoin version not recognized.");
            }
        };

        Ok(txid)
    }

    async fn proceed_receiver_session(
        &mut self,
        session: ReceiveSession,
        persister: &impl SessionPersister<SessionEvent = ReceiverSessionEvent>,
        max_fee_rate: FeeRate,
        blockchain_client: &BlockchainClient,
    ) -> Result<(), Error> {
        match session {
            ReceiveSession::Initialized(proposal) => {
                self.read_from_directory(proposal, persister, max_fee_rate, blockchain_client)
                    .await
            }
            ReceiveSession::UncheckedOriginalPayload(proposal) => {
                self.check_proposal(proposal, persister, max_fee_rate, blockchain_client)
                    .await
            }
            ReceiveSession::MaybeInputsOwned(proposal) => {
                self.check_inputs_not_owned(proposal, persister, max_fee_rate, blockchain_client)
                    .await
            }
            ReceiveSession::MaybeInputsSeen(proposal) => {
                self.check_no_inputs_seen_before(
                    proposal,
                    persister,
                    max_fee_rate,
                    blockchain_client,
                )
                .await
            }
            ReceiveSession::OutputsUnknown(proposal) => {
                self.identify_receiver_outputs(proposal, persister, max_fee_rate, blockchain_client)
                    .await
            }
            ReceiveSession::WantsOutputs(proposal) => {
                self.commit_outputs(proposal, persister, max_fee_rate, blockchain_client)
                    .await
            }
            ReceiveSession::WantsInputs(proposal) => {
                self.contribute_inputs(proposal, persister, max_fee_rate, blockchain_client)
                    .await
            }
            ReceiveSession::WantsFeeRange(proposal) => {
                self.apply_fee_range(proposal, persister, max_fee_rate, blockchain_client)
                    .await
            }
            ReceiveSession::ProvisionalProposal(proposal) => {
                self.finalize_proposal(proposal, persister, blockchain_client)
                    .await
            }
            ReceiveSession::PayjoinProposal(proposal) => {
                self.send_payjoin_proposal(proposal, persister, blockchain_client)
                    .await
            }
            ReceiveSession::Monitor(proposal) => {
                self.monitor_payjoin_proposal(proposal, persister, blockchain_client)
                    .await
            }
            ReceiveSession::HasReplyableError(error) => self.handle_error(error, persister).await,
            ReceiveSession::Closed(_) => Err(Error::Generic("Session closed".to_string())),
        }
    }

    async fn read_from_directory(
        &mut self,
        receiver: Receiver<Initialized>,
        persister: &impl SessionPersister<SessionEvent = ReceiverSessionEvent>,
        max_fee_rate: FeeRate,
        blockchain_client: &BlockchainClient,
    ) -> Result<(), Error> {
        let mut current_receiver_typestate = receiver;
        let next_receiver_typestate = loop {
            let (response, context) = self
                .post_via_relay(|relay| current_receiver_typestate.create_poll_request(relay))
                .await?;
            let state_transition = current_receiver_typestate
                .process_response(response.bytes().await?.to_vec().as_slice(), context)
                .save(persister);
            match state_transition {
                Ok(OptionalTransitionOutcome::Progress(next_state)) => {
                    println!("Got a request from the sender. Responding with a Payjoin proposal.");
                    break next_state;
                }
                Ok(OptionalTransitionOutcome::Stasis(current_state)) => {
                    current_receiver_typestate = current_state;
                    continue;
                }
                Err(e) => {
                    return Err(Error::Generic(format!(
                        "Error occurred when polling for Payjoin proposal from the directory: {e}"
                    )));
                }
            }
        };
        self.check_proposal(
            next_receiver_typestate,
            persister,
            max_fee_rate,
            blockchain_client,
        )
        .await
    }

    async fn check_proposal(
        &mut self,
        receiver: Receiver<UncheckedOriginalPayload>,
        persister: &impl SessionPersister<SessionEvent = ReceiverSessionEvent>,
        max_fee_rate: FeeRate,
        blockchain_client: &BlockchainClient,
    ) -> Result<(), Error> {
        let next_receiver_typestate = receiver
            .assume_interactive_receiver()
            .save(persister)
            .map_err(|e| {
                Error::Generic(format!(
                    "Error occurred when saving after assuming interactive receiver and not checking proposal broadcastability: {e}"
                ))
            })?;

        println!(
            "Checking whether the original proposal can be broadcasted itself is not supported. If the Payjoin fails, manually fall back to the transaction below."
        );
        println!(
            "{}",
            serialize_hex(&next_receiver_typestate.extract_tx_to_schedule_broadcast())
        );

        self.check_inputs_not_owned(
            next_receiver_typestate,
            persister,
            max_fee_rate,
            blockchain_client,
        )
        .await
    }

    async fn check_inputs_not_owned(
        &mut self,
        receiver: Receiver<MaybeInputsOwned>,
        persister: &impl SessionPersister<SessionEvent = ReceiverSessionEvent>,
        max_fee_rate: FeeRate,
        blockchain_client: &BlockchainClient,
    ) -> Result<(), Error> {
        let next_receiver_typestate = receiver
            .check_inputs_not_owned(&mut |input| Ok(self.wallet.is_mine(input.to_owned())))
            .save(persister)?;

        self.check_no_inputs_seen_before(
            next_receiver_typestate,
            persister,
            max_fee_rate,
            blockchain_client,
        )
        .await
    }

    async fn check_no_inputs_seen_before(
        &mut self,
        receiver: Receiver<MaybeInputsSeen>,
        persister: &impl SessionPersister<SessionEvent = ReceiverSessionEvent>,
        max_fee_rate: FeeRate,
        blockchain_client: &BlockchainClient,
    ) -> Result<(), Error> {
        let db = self.db.clone();
        let next_receiver_typestate = receiver
            .check_no_inputs_seen_before(&mut |input| Ok(db.insert_input_seen_before(*input)?))
            .save(persister)?;

        self.identify_receiver_outputs(
            next_receiver_typestate,
            persister,
            max_fee_rate,
            blockchain_client,
        )
        .await
    }

    async fn identify_receiver_outputs(
        &mut self,
        receiver: Receiver<OutputsUnknown>,
        persister: &impl SessionPersister<SessionEvent = ReceiverSessionEvent>,
        max_fee_rate: FeeRate,
        blockchain_client: &BlockchainClient,
    ) -> Result<(), Error> {
        let next_receiver_typestate = receiver
            .identify_receiver_outputs(&mut |output_script| {
                Ok(self.wallet.is_mine(output_script.to_owned()))
            })
            .save(persister)?;

        self.commit_outputs(
            next_receiver_typestate,
            persister,
            max_fee_rate,
            blockchain_client,
        )
        .await
    }

    async fn commit_outputs(
        &mut self,
        receiver: Receiver<WantsOutputs>,
        persister: &impl SessionPersister<SessionEvent = ReceiverSessionEvent>,
        max_fee_rate: FeeRate,
        blockchain_client: &BlockchainClient,
    ) -> Result<(), Error> {
        // This is a typestate to modify existing receiver-owned outputs in case the receiver wants
        // to do that. This is a very simple implementation of Payjoin so we are just going
        // to commit to the existing outputs which the sender included in the original proposal.
        let next_receiver_typestate = receiver.commit_outputs().save(persister).map_err(|e| {
            Error::Generic(format!(
                "Error occurred when saving after committing to the outputs in the proposal: {e}"
            ))
        })?;
        self.contribute_inputs(
            next_receiver_typestate,
            persister,
            max_fee_rate,
            blockchain_client,
        )
        .await
    }

    async fn contribute_inputs(
        &mut self,
        receiver: Receiver<WantsInputs>,
        persister: &impl SessionPersister<SessionEvent = ReceiverSessionEvent>,
        max_fee_rate: FeeRate,
        blockchain_client: &BlockchainClient,
    ) -> Result<(), Error> {
        let candidate_inputs: Vec<InputPair> = self
            .wallet
            .list_unspent()
            .filter(|output| output.chain_position.is_confirmed())
            .map(|output| {
                let psbtin = self
                    .wallet
                    .get_psbt_input(output.clone(), None, false)
                    .expect(
                        "Failed to get the PSBT Input using the output of the unspent transaction",
                    );
                let txin = TxIn {
                    previous_output: output.outpoint,
                    ..Default::default()
                };
                InputPair::new(txin, psbtin, None)
                    .expect("Failed to create InputPair when contributing outputs to the proposal")
            })
            .collect();
        let selected_input = receiver.try_preserving_privacy(candidate_inputs)?;

        let next_receiver_typestate = receiver.contribute_inputs(vec![selected_input])?
            .commit_inputs().save(persister)
            .map_err(|e| {
                Error::Generic(format!("Error occurred when saving after committing to the inputs after receiver contribution: {e}"))
            })?;

        self.apply_fee_range(
            next_receiver_typestate,
            persister,
            max_fee_rate,
            blockchain_client,
        )
        .await
    }

    async fn apply_fee_range(
        &mut self,
        receiver: Receiver<WantsFeeRange>,
        persister: &impl SessionPersister<SessionEvent = ReceiverSessionEvent>,
        max_fee_rate: FeeRate,
        blockchain_client: &BlockchainClient,
    ) -> Result<(), Error> {
        let next_receiver_typestate = receiver
            .apply_fee_range(None, Some(max_fee_rate))
            .save(persister)?;
        self.finalize_proposal(next_receiver_typestate, persister, blockchain_client)
            .await
    }

    async fn finalize_proposal(
        &mut self,
        receiver: Receiver<ProvisionalProposal>,
        persister: &impl SessionPersister<SessionEvent = ReceiverSessionEvent>,
        blockchain_client: &BlockchainClient,
    ) -> Result<(), Error> {
        let next_receiver_typestate = receiver
            .finalize_proposal(|psbt| {
                let mut psbt_clone = psbt.clone();

                // We cannot finalize the transaction for broadcasting as it does not have the
                // sender signatures yet. Hence, we only care about whether this returns an Err.
                let _ = !self
                    .wallet
                    .sign(&mut psbt_clone, SignOptions::default())
                    .map_err(|e| {
                        ImplementationError::from(
                            format!("Error occurred when signing the Payjoin PSBT: {e}").as_str(),
                        )
                    })?;

                Ok(psbt_clone)
            })
            .save(persister)?;

        self.send_payjoin_proposal(next_receiver_typestate, persister, blockchain_client)
            .await
    }

    async fn send_payjoin_proposal(
        &mut self,
        receiver: Receiver<PayjoinProposal>,
        persister: &impl SessionPersister<SessionEvent = ReceiverSessionEvent>,
        blockchain_client: &BlockchainClient,
    ) -> Result<(), Error> {
        let (res, ctx) = self
            .post_via_relay(|relay| receiver.create_post_request(relay))
            .await?;
        let payjoin_psbt = receiver.psbt().clone();
        let next_receiver_typestate = receiver
            .process_response(&res.bytes().await?, ctx)
            .save(persister)?;
        println!(
            "Response successful. TXID: {}",
            payjoin_psbt.extract_tx_unchecked_fee_rate().compute_txid()
        );
        return self
            .monitor_payjoin_proposal(next_receiver_typestate, persister, blockchain_client)
            .await;
    }

    /// Polls the blockchain periodically and checks whether the Payjoin was broadcasted by the
    /// sender.
    ///
    /// This function syncs the wallet at regular intervals and checks for the Payjoin transaction
    /// in a loop until it is detected or a timeout is reached. Since [`BlockchainClient::sync_wallet`]
    /// accepts a reference to the BlockchainClient, we can call it multiple times in a loop.
    async fn monitor_payjoin_proposal(
        &mut self,
        receiver: Receiver<Monitor>,
        persister: &impl SessionPersister<SessionEvent = ReceiverSessionEvent>,
        blockchain_client: &BlockchainClient,
    ) -> Result<(), Error> {
        let poll_interval = tokio::time::Duration::from_millis(200);
        let sync_interval = tokio::time::Duration::from_secs(3);
        let timeout_duration = tokio::time::Duration::from_secs(15);

        println!(
            "Polling for Payjoin transaction broadcast. This may take up to {} seconds...",
            timeout_duration.as_secs()
        );
        let result = tokio::time::timeout(timeout_duration, async {
            let mut poll_timer = tokio::time::interval(poll_interval);
            let mut sync_timer = tokio::time::interval(sync_interval);
            poll_timer.tick().await;
            sync_timer.tick().await;
            blockchain_client.sync_wallet(self.wallet).await?;

            loop {
                tokio::select! {
                    _ = poll_timer.tick() => {
                        // Time to check payment
                        let check_result = receiver
                            .check_payment(
                                |txid| {
                                    let Some(tx_details) = self.wallet.tx_details(txid) else {
                                        return Err(ImplementationError::from("Cannot find the transaction in the mempool or the blockchain"));
                                    };

                                    let is_seen = matches!(tx_details.chain_position, bdk_wallet::chain::ChainPosition::Confirmed { .. } | bdk_wallet::chain::ChainPosition::Unconfirmed { first_seen: Some(_), .. });

                                    if is_seen {
                                        return Ok(Some(tx_details.tx.as_ref().clone()));
                                    }
                                Err(ImplementationError::from("Cannot find the transaction in the mempool or the blockchain"))
                                }
                            )
                            .save(persister);

                        if let Ok(OptionalTransitionOutcome::Progress(_)) = check_result {
                            println!("Payjoin transaction detected in the mempool!");
                            return Ok(());
                        }
                        // For Stasis or Err, continue polling (implicit - falls through to next loop iteration)
                    }
                    _ = sync_timer.tick() => {
                        // Time to sync wallet
                        blockchain_client.sync_wallet(self.wallet).await?;
                    }
                }
            }
        })
        .await;

        match result {
            Ok(ok) => ok,
            Err(_) => Err(Error::Generic(format!(
                "Timeout waiting for Payjoin transaction broadcast after {:?}. Check the state of the transaction manually after running the sync command.",
                timeout_duration
            ))),
        }
    }

    async fn handle_error(
        &self,
        receiver: Receiver<HasReplyableError>,
        persister: &impl SessionPersister<SessionEvent = ReceiverSessionEvent>,
    ) -> Result<(), Error> {
        let (err_response, err_ctx) = self
            .post_via_relay(|relay| receiver.create_error_request(relay))
            .await?;

        let err_bytes = match err_response.bytes().await {
            Ok(bytes) => bytes,
            Err(e) => {
                return Err(Error::Generic(format!(
                    "Failed to get error response bytes: {}",
                    e
                )));
            }
        };

        if let Err(e) = receiver
            .process_error_response(&err_bytes, err_ctx)
            .save(persister)
        {
            return Err(Error::Generic(format!(
                "Failed to process error response: {}",
                e
            )));
        }

        Ok(())
    }

    async fn proceed_sender_session(
        &self,
        session: SendSession,
        persister: &impl SessionPersister<SessionEvent = SenderSessionEvent>,
        blockchain_client: &BlockchainClient,
    ) -> Result<Txid, Error> {
        match session {
            SendSession::WithReplyKey(context) => {
                self.post_original_proposal(context, persister, blockchain_client)
                    .await
            }
            SendSession::PollingForProposal(context) => {
                self.get_proposed_payjoin_proposal(context, persister, blockchain_client)
                    .await
            }
            SendSession::Closed(SenderSessionOutcome::Success(psbt)) => {
                self.process_payjoin_proposal(psbt, blockchain_client).await
            }
            _ => Err(Error::Generic("Unexpected SendSession state!".to_string())),
        }
    }

    async fn post_original_proposal(
        &self,
        sender: Sender<WithReplyKey>,
        persister: &impl SessionPersister<SessionEvent = SenderSessionEvent>,
        blockchain_client: &BlockchainClient,
    ) -> Result<Txid, Error> {
        let (response, ctx) = self
            .post_via_relay(|relay| sender.create_v2_post_request(relay))
            .await?;
        let sender = sender
            .process_response(&response.bytes().await?, ctx)
            .save(persister)?;
        self.get_proposed_payjoin_proposal(sender, persister, blockchain_client)
            .await
    }

    async fn get_proposed_payjoin_proposal(
        &self,
        sender: Sender<PollingForProposal>,
        persister: &impl SessionPersister<SessionEvent = SenderSessionEvent>,
        blockchain_client: &BlockchainClient,
    ) -> Result<Txid, Error> {
        let mut sender = sender.clone();
        loop {
            let (response, ctx) = self
                .post_via_relay(|relay| sender.create_poll_request(relay))
                .await?;
            let processed_response = sender
                .process_response(&response.bytes().await?, ctx)
                .save(persister);
            match processed_response {
                Ok(OptionalTransitionOutcome::Progress(psbt)) => {
                    println!("Proposal received. Processing...");
                    return self.process_payjoin_proposal(psbt, blockchain_client).await;
                }
                Ok(OptionalTransitionOutcome::Stasis(current_state)) => {
                    println!("No response yet. Continuing polling...");
                    sender = current_state;
                    continue;
                }
                Err(e) => {
                    break Err(Error::Generic(format!(
                        "Error occurred when polling for Payjoin v2 proposal: {e}"
                    )));
                }
            }
        }
    }

    async fn process_payjoin_proposal(
        &self,
        mut psbt: Psbt,
        blockchain_client: &BlockchainClient,
    ) -> Result<Txid, Error> {
        if !self.wallet.sign(&mut psbt, SignOptions::default())? {
            return Err(Error::Generic(
                "Failed to sign and finalize the Payjoin proposal PSBT.".to_string(),
            ));
        }

        blockchain_client
            .broadcast(psbt.extract_tx_fee_rate_limit()?)
            .await
    }

    async fn send_payjoin_post_request(
        &self,
        req: payjoin::Request,
    ) -> reqwest::Result<reqwest::Response> {
        self.post_request(&req.url, req.content_type, req.body)
            .await
    }

    async fn post_request(
        &self,
        url: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> reqwest::Result<reqwest::Response> {
        self.http_client
            .post(url)
            .header("Content-Type", content_type)
            .body(body)
            .send()
            .await?
            .error_for_status()
    }

    async fn post_via_relay<F, T, E>(&self, mut build: F) -> Result<(reqwest::Response, T), Error>
    where
        F: FnMut(&str) -> Result<(payjoin::Request, T), E>,
        E: std::fmt::Display,
    {
        loop {
            let relay = self.relay_manager.choose_relay()?;
            // Build a fresh request for each attempt. Reusing an OHTTP
            // ciphertext would let relays correlate retransmissions.
            let (req, context) = build(relay.as_str())
                .map_err(|e| Error::Generic(format!("Failed to create OHTTP request: {e}")))?;

            match self.send_payjoin_post_request(req).await {
                Ok(response) => return Ok((response, context)),
                Err(e) => {
                    tracing::debug!("Request to OHTTP relay {relay} failed: {e:?}");
                    self.relay_manager.add_failed_relay(relay);
                }
            }
        }
    }

    /// Resume pending payjoin sessions from the database
    pub async fn resume_payjoins(
        &mut self,
        _directory: String,
        ohttp_relays: Vec<String>,
        session_id: Option<i64>,
        blockchain_client: &BlockchainClient,
    ) -> Result<ResumeOutcome, Error> {
        let db = self.db.clone();
        let mut recv_session_ids = db.get_recv_session_ids()?;
        let mut send_session_ids = db.get_send_session_ids()?;

        if let Some(session_id) = session_id {
            recv_session_ids.retain(|id| id.as_i64() == session_id);
            send_session_ids.retain(|id| id.as_i64() == session_id);

            if recv_session_ids.is_empty() && send_session_ids.is_empty() {
                return Ok(ResumeOutcome::NoSessionWithId(session_id));
            }
        }

        if recv_session_ids.is_empty() && send_session_ids.is_empty() {
            return Ok(ResumeOutcome::NoSessions);
        }

        let ohttp_relays: Vec<url::Url> = ohttp_relays
            .into_iter()
            .map(|s| url::Url::parse(&s))
            .collect::<Result<_, _>>()
            .map_err(|e| Error::Generic(format!("Failed to parse OHTTP URLs: {e}")))?;
        self.relay_manager.configure(ohttp_relays)?;

        let max_fee_rate = FeeRate::BROADCAST_MIN;
        let total_sessions = recv_session_ids.len() + send_session_ids.len();
        let mut completed = 0usize;
        let mut timed_out = 0usize;
        let mut failed = 0usize;

        println!("Resuming {} payjoin session(s)...\n", total_sessions);

        // Resume receiver sessions
        for session_id in recv_session_ids {
            let persister = ReceiverPersister::from_id(db.clone(), session_id.clone());
            match replay_receiver_event_log(&persister) {
                Ok((receiver_state, _)) => {
                    println!("Resuming receiver session {}", session_id);
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(30),
                        self.proceed_receiver_session(
                            receiver_state,
                            &persister,
                            max_fee_rate,
                            blockchain_client,
                        ),
                    )
                    .await
                    {
                        Ok(Ok(_)) => {
                            completed += 1;
                        }
                        Ok(Err(e)) => {
                            failed += 1;
                            println!("Receiver session {} failed: {}", session_id, e);
                        }
                        Err(_) => {
                            timed_out += 1;
                            println!("Receiver session {} timed out", session_id);
                        }
                    }
                }
                Err(e) => {
                    failed += 1;
                    println!("Failed to replay receiver session {}: {:?}", session_id, e);
                }
            }
        }

        // Resume sender sessions
        for session_id in send_session_ids {
            let persister = SenderPersister::from_id(db.clone(), session_id.clone());
            match replay_sender_event_log(&persister) {
                Ok((sender_state, _)) => {
                    println!("Resuming sender session {}", session_id);
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(30),
                        self.proceed_sender_session(sender_state, &persister, blockchain_client),
                    )
                    .await
                    {
                        Ok(Ok(_)) => {
                            completed += 1;
                        }
                        Ok(Err(e)) => {
                            failed += 1;
                            println!("Sender session {} failed: {}", session_id, e);
                        }
                        Err(_) => {
                            timed_out += 1;
                            println!("Sender session {} timed out", session_id);
                        }
                    }
                }
                Err(e) => {
                    failed += 1;
                    println!("Failed to replay sender session {}: {:?}", session_id, e);
                }
            }
        }

        Ok(ResumeOutcome::Resumed {
            total: total_sessions,
            completed,
            timed_out,
            failed,
        })
    }

    /// Show payjoin session history
    pub fn history(
        datadir: Option<std::path::PathBuf>,
        wallet_name: &str,
    ) -> Result<Vec<SessionHistoryRow>, Error> {
        let db = open_payjoin_db(datadir, wallet_name)?;
        let mut send_rows: Vec<SessionHistoryRow> = Vec::new();
        let mut recv_rows: Vec<SessionHistoryRow> = Vec::new();

        // Active send sessions
        for session_id in db
            .get_send_session_ids()
            .map_err(|e| Error::Generic(format!("{e}")))?
        {
            let persister = SenderPersister::from_id(db.clone(), session_id.clone());
            let status = match replay_sender_event_log(&persister) {
                Ok((state, _)) => state.status_text().to_string(),
                Err(e) => e.to_string(),
            };
            send_rows.push(SessionHistoryRow {
                id: session_id.to_string(),
                role: "Sender",
                status,
                completed_at: None,
            });
        }

        // Active receive sessions
        for session_id in db
            .get_recv_session_ids()
            .map_err(|e| Error::Generic(format!("{e}")))?
        {
            let persister = ReceiverPersister::from_id(db.clone(), session_id.clone());
            let status = match replay_receiver_event_log(&persister) {
                Ok((state, _)) => state.status_text().to_string(),
                Err(e) => e.to_string(),
            };
            recv_rows.push(SessionHistoryRow {
                id: session_id.to_string(),
                role: "Receiver",
                status,
                completed_at: None,
            });
        }

        // Completed send sessions
        for (session_id, completed_at) in db
            .get_inactive_send_session_ids()
            .map_err(|e| Error::Generic(format!("{e}")))?
        {
            let persister = SenderPersister::from_id(db.clone(), session_id.clone());
            let status = match replay_sender_event_log(&persister) {
                Ok((state, _)) => state.status_text().to_string(),
                Err(e) => e.to_string(),
            };
            let completed_at = db
                .format_unix_timestamp(completed_at)
                .map_err(|e| Error::Generic(format!("{e}")))?;
            send_rows.push(SessionHistoryRow {
                id: session_id.to_string(),
                role: "Sender",
                status,
                completed_at: Some(completed_at),
            });
        }

        // Completed receive sessions
        for (session_id, completed_at) in db
            .get_inactive_recv_session_ids()
            .map_err(|e| Error::Generic(format!("{e}")))?
        {
            let persister = ReceiverPersister::from_id(db.clone(), session_id.clone());
            let status = match replay_receiver_event_log(&persister) {
                Ok((state, _)) => state.status_text().to_string(),
                Err(e) => e.to_string(),
            };
            let completed_at = db
                .format_unix_timestamp(completed_at)
                .map_err(|e| Error::Generic(format!("{e}")))?;
            recv_rows.push(SessionHistoryRow {
                id: session_id.to_string(),
                role: "Receiver",
                status,
                completed_at: Some(completed_at),
            });
        }

        send_rows.extend(recv_rows);
        Ok(send_rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::Network;
    use std::net::TcpListener;
    use std::sync::mpsc::{Receiver, channel};
    use std::thread;
    use std::time::Duration;
    use tempfile::TempDir;

    const DESCRIPTOR: &str = "wpkh(tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp/0/*)";

    fn spawn_listener() -> (String, Receiver<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let addr = listener.local_addr().unwrap().to_string();
        let (tx, rx) = channel();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                drop(stream);
                if tx.send(()).is_err() {
                    break;
                }
            }
        });
        (addr, rx)
    }

    fn test_wallet() -> Wallet {
        Wallet::create_single(DESCRIPTOR)
            .network(Network::Testnet)
            .create_wallet_no_persist()
            .expect("test wallet")
    }

    #[tokio::test]
    async fn send_payjoin_post_request_routes_through_socks5_proxy() {
        let (proxy_addr, proxy_rx) = spawn_listener();
        let (endpoint_addr, endpoint_rx) = spawn_listener();

        let proxy = reqwest::Proxy::all(format!("socks5h://{proxy_addr}")).expect("socks5h proxy");
        let client = reqwest::Client::builder()
            .proxy(proxy)
            .timeout(Duration::from_secs(5))
            .build()
            .expect("proxied client");

        let temp_dir = TempDir::new().expect("tempdir");
        let mut wallet = test_wallet();
        let manager = PayjoinManager::new(
            &mut wallet,
            Some(temp_dir.path().to_path_buf()),
            "proxy_post_test",
            Some(client),
            Some(Duration::from_secs(5)),
        )
        .expect("payjoin manager");

        let res = manager
            .post_request(
                &format!("http://{endpoint_addr}/pj"),
                "text/plain",
                b"psbt-payload".to_vec(),
            )
            .await;
        assert!(
            res.is_err(),
            "stub proxy should fail rather than fall back to a direct POST"
        );
        assert!(
            proxy_rx.recv_timeout(Duration::from_secs(5)).is_ok(),
            "Payjoin POST did not contact the SOCKS5 proxy"
        );
        assert!(
            endpoint_rx
                .recv_timeout(Duration::from_millis(200))
                .is_err(),
            "Payjoin POST connected directly to the endpoint despite --proxy"
        );
    }

    #[tokio::test]
    async fn send_payjoin_post_request_without_proxy_connects_directly() {
        let (endpoint_addr, endpoint_rx) = spawn_listener();

        let temp_dir = TempDir::new().expect("tempdir");
        let mut wallet = test_wallet();
        let manager = PayjoinManager::new(
            &mut wallet,
            Some(temp_dir.path().to_path_buf()),
            "direct_post_test",
            None,
            None,
        )
        .expect("payjoin manager");

        let res = manager
            .post_request(
                &format!("http://{endpoint_addr}/pj"),
                "text/plain",
                b"psbt-payload".to_vec(),
            )
            .await;
        assert!(res.is_err());
        assert!(
            endpoint_rx.recv_timeout(Duration::from_secs(5)).is_ok(),
            "direct Payjoin POST did not reach the endpoint"
        );
    }
}
