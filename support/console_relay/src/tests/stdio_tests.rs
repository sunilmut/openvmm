// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Raw PTY stdio relay tests using `util-linux` `script`.

use super::*;
use futures::StreamExt;
use futures::TryStreamExt;
use std::io::Write;

struct InputRecorder(mesh::Sender<Vec<u8>>);

impl AsyncWrite for InputRecorder {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.0.send(bytes.to_vec());
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn spawn_script_child(
    test_path: &str,
    env_key: &str,
    env_val: &OsStr,
    stdin_bytes: &[u8],
) -> std::process::Child {
    let exe = std::env::current_exe().unwrap();
    let quoted_exe = exe.as_os_str().to_str().unwrap().replace('\'', "'\\''");
    let command = format!("'{quoted_exe}' --exact {test_path} --nocapture");
    let mut child = Command::new("script")
        .args([
            "--quiet",
            "--return",
            "--echo",
            "never",
            "--command",
            &command,
            "/dev/null",
        ])
        .env(env_key, env_val)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("stdio test requires util-linux script");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_bytes)
        .unwrap();
    child
}

fn assert_pty_output(out: &std::process::Output, expected_out: &[u8], expected_title_cmd: &[u8]) {
    assert!(
        out.status.success(),
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let out_count = out
        .stdout
        .windows(expected_out.len())
        .filter(|b| *b == expected_out)
        .count();
    let title_count = out
        .stdout
        .windows(expected_title_cmd.len())
        .filter(|b| *b == expected_title_cmd)
        .count();
    assert_eq!(out_count, 1);
    assert_eq!(title_count, 1);
}

fn run_raw_stdio_child(expected_input: &'static [u8], output: &'static [u8], title: &str) {
    let (sender, mut receiver) = mesh::channel::<Vec<u8>>();
    let read = futures::stream::once(async move {
        let mut input = Vec::new();
        while input.len() < expected_input.len() {
            input.extend(receiver.recv().await.unwrap());
        }
        assert_eq!(input, expected_input);
        Ok::<_, std::io::Error>(output.to_vec())
    })
    .boxed()
    .into_async_read();
    block_on(relay_stdio(read, InputRecorder(sender), title)).unwrap();
}

async fn run_public_stdio_server(
    driver: &DefaultDriver,
    listener: &mut PolledSocket<UnixListener>,
    expected_input: &[u8],
    output: &[u8],
) -> anyhow::Result<()> {
    let (stream, _) = listener.accept().await?;
    let mut stream = PolledSocket::new(driver, stream)?;
    let mut input = vec![0; expected_input.len()];
    stream.read_exact(&mut input).await?;
    assert_eq!(input, expected_input);
    stream.write_all(output).await?;
    stream.close().await?;
    let mut tail = Vec::new();
    stream.read_to_end(&mut tail).await?;
    assert!(tail.is_empty());
    Ok(())
}

// Test: Run raw stdio relay under util-linux script in a child PTY.
// Expected: Input forwards completely, binary output and OSC title appear once.
#[test]
fn raw_stdio_forwards_input_output_and_title_in_isolated_terminal() {
    const CHILD: &str = "OPENVMM_CONSOLE_RELAY_STDIO_CHILD";
    const INPUT: &[u8] = b"stdin-probe\n";
    const OUTPUT: &[u8] = b"stdout-probe\0\xff\n";
    const TITLE: &str = "raw-console-title-probe";
    const TITLE_CMD: &[u8] = b"\x1b]0;raw-console-title-probe\x07";
    if std::env::var_os(CHILD).is_some() {
        run_raw_stdio_child(INPUT, OUTPUT, TITLE);
        return;
    }
    let test_path =
        "tests::stdio_tests::raw_stdio_forwards_input_output_and_title_in_isolated_terminal";
    let child = spawn_script_child(test_path, CHILD, OsStr::new("1"), INPUT);
    let out = child.wait_with_output().unwrap();
    assert_pty_output(&out, OUTPUT, TITLE_CMD);
}

const PUBLIC_STDIO_PATH_ENV: &str = "OPENVMM_CONSOLE_RELAY_PUBLIC_STDIO_PATH";
const PUBLIC_STDIO_INPUT: &[u8] = b"public-input\n";
const PUBLIC_STDIO_OUTPUT: &[u8] = b"public-output\0\xff\n";
const PUBLIC_STDIO_TITLE: &str = "public-console-title";
const PUBLIC_STDIO_TITLE_CMD: &[u8] = b"\x1b]0;public-console-title\x07";

fn wait_child_in_thread(
    child: std::process::Child,
) -> (
    std::thread::JoinHandle<()>,
    mesh::Receiver<Result<std::process::Output, String>>,
) {
    let (tx, rx) = mesh::channel();
    let handle = std::thread::spawn(move || {
        tx.send(child.wait_with_output().map_err(|e| e.to_string()));
    });
    (handle, rx)
}

// Test: Run public socket-to-stdio relay in a script-created child PTY.
// Expected: Public relay forwards input/binary output and emits OSC title once.
#[async_test]
async fn public_relay_console_forwards_binary_io_and_title(driver: DefaultDriver) {
    if let Some(path) = std::env::var_os(PUBLIC_STDIO_PATH_ENV) {
        relay_console(Path::new(&path), PUBLIC_STDIO_TITLE).unwrap();
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("public.sock");
    let mut listener = PolledSocket::new(&driver, UnixListener::bind(&path).unwrap()).unwrap();
    let test_path = "tests::stdio_tests::public_relay_console_forwards_binary_io_and_title";
    let child = spawn_script_child(
        test_path,
        PUBLIC_STDIO_PATH_ENV,
        path.as_os_str(),
        PUBLIC_STDIO_INPUT,
    );
    let (waiter, mut rx) = wait_child_in_thread(child);
    let server = run_public_stdio_server(
        &driver,
        &mut listener,
        PUBLIC_STDIO_INPUT,
        PUBLIC_STDIO_OUTPUT,
    );
    let completion = async { rx.recv().await?.map_err(anyhow::Error::msg) };
    let ((), out) = try_join(server, completion).await.unwrap();
    waiter.join().unwrap();
    assert_pty_output(&out, PUBLIC_STDIO_OUTPUT, PUBLIC_STDIO_TITLE_CMD);
}
