//! The daemon only needs the device key. Unlock the circle seed for one
//! administrative operation at a time, using the same age format as Go.
use age::{Decryptor, Encryptor, scrypt, secrecy::SecretString};
use anyhow::{Context, Result, ensure};
use libp2p::identity::Keypair;
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

pub(super) fn did(key: &Keypair) -> Result<String> {
    Ok(public_did(key.public().try_into_ed25519()?.to_bytes()))
}

pub(super) fn public_did(public: [u8; 32]) -> String {
    let mut bytes = vec![0xed, 1];
    bytes.extend(public);
    format!("did:key:z{}", bs58::encode(bytes).into_string())
}

pub(super) fn owner(path: &Path, root: &str, pass: Option<&Path>) -> Result<Keypair> {
    let cipher = fs::read(path).context("cannot read owner key")?;
    unlock(&cipher, root, passphrase(pass, false)?)
}

pub(super) fn passphrase(file: Option<&Path>, new: bool) -> Result<SecretString> {
    let text = if let Some(path) = file {
        let mut line = fs::read_to_string(path).context("reading passphrase file")?;
        if line.ends_with('\n') {
            line.pop();
            if line.ends_with('\r') {
                line.pop();
            }
        }
        line
    } else {
        let prompt = if new {
            "New circle passphrase: "
        } else {
            "Circle passphrase: "
        };
        let line = Zeroizing::new(rpassword::prompt_password(prompt)?);
        if new {
            let again = Zeroizing::new(rpassword::prompt_password("Repeat passphrase: ")?);
            ensure!(line == again, "passphrases differ");
        }
        line.to_string()
    };
    ensure!(
        !text.is_empty() && !text.contains(['\r', '\n']),
        "expected one nonempty passphrase"
    );
    Ok(text.into())
}

pub(super) fn encrypt(key: &Keypair, pass: SecretString) -> Result<Vec<u8>> {
    let key = key.clone().try_into_ed25519()?;
    let mut recipient = scrypt::Recipient::new(pass);
    recipient.set_work_factor(18);
    let encryptor = Encryptor::with_recipients(std::iter::once(&recipient as _))?;
    let mut output = encryptor.wrap_output(Vec::new())?;
    output.write_all(key.secret().as_ref())?;
    Ok(output.finish()?)
}

pub(super) fn unlock(cipher: &[u8], root: &str, pass: SecretString) -> Result<Keypair> {
    let mut identity = scrypt::Identity::new(pass);
    identity.set_max_work_factor(19);
    let input = Decryptor::new(cipher)?.decrypt(std::iter::once(&identity as _))?;
    let mut seed = Zeroizing::new(Vec::with_capacity(33));
    input.take(33).read_to_end(&mut seed)?;
    ensure!(seed.len() == 32, "invalid circle seed");
    let key = Keypair::ed25519_from_bytes(seed.as_mut_slice())?;
    ensure!(did(&key)? == root, "owner key does not match circle");
    Ok(key)
}
