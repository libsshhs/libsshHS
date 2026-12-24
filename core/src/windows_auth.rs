//! Windows client authentication after the authenticated key exchange and service accept.
//! Each context has exactly one method. A partial success never changes that method.
use crate::connection::{next_auth_reply, tagged};
use crate::session::{Error, Kind, Port, Result};
use crate::transport::Transport;
use crate::wire::{number, string, Fields};
use zeroize::Zeroizing;

const PASSWORD_LIMIT: usize = 4096;
const ANSWER_LIMIT: usize = 2048;
const PROMPTS_PER_ROUND: u32 = 16;
const MAX_ROUNDS: usize = 16;
const MAX_PROMPTS: usize = 64;
const MAX_CHANGES: usize = 3;

#[derive(Clone, Copy, PartialEq, Default)]
pub(crate) enum Method {
    #[default]
    PublicKey,
    Password,
    KeyboardInteractive,
}

impl TryFrom<u32> for Method {
    type Error = Error;
    fn try_from(method: u32) -> Result<Self> {
        match method {
            0 => Ok(Self::PublicKey),
            1 => Ok(Self::Password),
            2 => Ok(Self::KeyboardInteractive),
            _ => Err(Error::Invalid),
        }
    }
}

fn request(user: &[u8], method: &[u8]) -> Vec<u8> {
    let mut msg = tagged(50, user);
    string(&mut msg, b"ssh-connection");
    string(&mut msg, method);
    msg
}

// RFC 4252 sections 5.1 and 5.2. Check the complete name-list and the partial
// success flag before asking the application for any credential.
pub(crate) fn failure(msg: &[u8], method: &[u8]) -> Result<bool> {
    let mut fields = Fields(msg);
    if fields.byte()? != 51 {
        return Err(Error::Protocol);
    }
    let list = fields.string()?;
    let partial = fields.byte()? != 0;
    fields.end()?;
    let mut found = false;
    if !list.is_empty() {
        for name in list.split(|&b| b == b',') {
            if !(1..=64).contains(&name.len()) || !name.iter().all(u8::is_ascii_graphic) {
                return Err(Error::Protocol);
            }
            found |= name == method;
        }
    }
    Ok(found && !partial)
}

pub(crate) async fn authenticate(
    wire: &mut Transport<'_>,
    user: &[u8],
    method: Method,
) -> Result<()> {
    let name: &[u8] = match method {
        Method::Password => b"password",
        Method::KeyboardInteractive => b"keyboard-interactive",
        Method::PublicKey => return Err(Error::Invalid),
    };
    wire.send(&request(user, b"none")).await?;
    let offer = next_auth_reply(wire).await?;
    if offer == [52] || !failure(&offer, name)? {
        return Err(Error::Auth);
    }
    let mut header = request(user, name);
    if method == Method::Password {
        return password(wire, &header).await;
    }
    string(&mut header, b""); // Language and submethods (RFC 4256 section 3.1).
    string(&mut header, b"");
    wire.send(&header).await?;
    keyboard_interactive(wire).await
}

// 60 is method-specific. Reject trailing bytes on success and malformed failures.
fn finished(msg: &[u8]) -> Result<bool> {
    match msg {
        [52] => Ok(true),
        [60, ..] => Ok(false),
        [51, ..] => {
            failure(msg, b"")?;
            Err(Error::Auth)
        }
        _ => Err(Error::Protocol),
    }
}

// Return length-delimited UTF-8. Never pass terminal escapes, NUL or directional
// overrides through to the host application as part of a remote prompt.
fn text(fields: &mut Fields<'_>, multiline: bool) -> Result<Vec<u8>> {
    let value = std::str::from_utf8(fields.string()?).map_err(|_| Error::Protocol)?;
    Ok(value
        .replace(
            |c: char| {
                (c.is_control() && !(multiline && matches!(c, '\r' | '\n' | '\t')))
                    || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            },
            "\u{fffd}",
        )
        .into_bytes())
}

type Secret = Zeroizing<Vec<u8>>;

async fn secret(port: &Port, kind: Kind, echo: u32, prompt: Vec<u8>, limit: usize) -> Secret {
    // Move the queued vector into its guard without copying or suspending again.
    Secret::new(port.channel(kind, echo, prompt, limit).await)
}

fn password_packet(header: &[u8], current: &[u8], replacement: Option<&[u8]>) -> Secret {
    // Reserve the entire packet before adding the first secret. Reallocating
    // afterwards would leave plaintext in a discarded allocation.
    let len = header.len() + 5 + current.len() + replacement.map_or(0, |p| 4 + p.len());
    let mut msg = Secret::new(Vec::with_capacity(len));
    msg.extend_from_slice(header);
    msg.push(u8::from(replacement.is_some()));
    string(&mut msg, current);
    if let Some(new) = replacement {
        string(&mut msg, new);
    }
    msg
}

async fn password(wire: &mut Transport<'_>, header: &[u8]) -> Result<()> {
    let current = secret(&wire.port, Kind::Password, 0, Vec::new(), PASSWORD_LIMIT).await;
    wire.send(&password_packet(header, &current, None)).await?;
    // RFC 4252 section 8 requires the original password again on a change.
    for changes in 0..=MAX_CHANGES {
        let reply = next_auth_reply(wire).await?;
        if finished(&reply)? {
            return Ok(());
        }
        if changes == MAX_CHANGES {
            return Err(Error::Auth);
        }
        let mut fields = Fields(&reply[1..]);
        let prompt = text(&mut fields, true)?;
        fields.string()?; // Language.
        fields.end()?;
        let new = secret(&wire.port, Kind::NewPassword, 0, prompt, PASSWORD_LIMIT).await;
        wire.send(&password_packet(header, &current, Some(&new)))
            .await?;
    }
    Err(Error::Auth)
}

struct Challenge {
    name: Vec<u8>,
    instruction: Vec<u8>,
    prompts: Vec<(Vec<u8>, bool)>,
}

impl Challenge {
    fn parse(payload: &[u8]) -> Result<Self> {
        let mut fields = Fields(payload);
        let name = text(&mut fields, false)?;
        let instruction = text(&mut fields, true)?;
        fields.string()?; // Deprecated language tag.
        let count = fields.number()?;
        if count > PROMPTS_PER_ROUND {
            return Err(Error::Protocol);
        }
        let mut prompts = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let prompt = text(&mut fields, false)?;
            if prompt.is_empty() {
                return Err(Error::Protocol);
            }
            prompts.push((prompt, fields.byte()? != 0));
        }
        fields.end()?;
        Ok(Self {
            name,
            instruction,
            prompts,
        })
    }

    async fn respond(self, port: &Port) -> Secret {
        let count = self.prompts.len() as u32;
        port.channel(Kind::KbdintName, count, self.name, 0).await;
        port.channel(Kind::KbdintInstruction, count, self.instruction, 0)
            .await;
        // A zero-prompt informational round still requires INFO_RESPONSE.
        let mut msg = Secret::new(Vec::with_capacity(
            5 + self.prompts.len() * (4 + ANSWER_LIMIT),
        ));
        msg.push(61);
        number(&mut msg, count);
        for (prompt, echo) in self.prompts {
            let answer = secret(
                port,
                Kind::KbdintPrompt,
                u32::from(echo),
                prompt,
                ANSWER_LIMIT,
            )
            .await;
            string(&mut msg, &answer);
        }
        msg
    }
}

async fn keyboard_interactive(wire: &mut Transport<'_>) -> Result<()> {
    let mut remaining = MAX_PROMPTS;
    for round in 0..=MAX_ROUNDS {
        let reply = next_auth_reply(wire).await?;
        if finished(&reply)? {
            return Ok(());
        }
        if round == MAX_ROUNDS {
            return Err(Error::Auth);
        }
        // Validate the entire round before showing even its first field.
        let challenge = Challenge::parse(&reply[1..])?;
        remaining = remaining
            .checked_sub(challenge.prompts.len())
            .ok_or(Error::Auth)?;
        wire.send(&challenge.respond(&wire.port).await).await?;
    }
    Err(Error::Auth)
}
