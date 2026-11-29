// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use futures::StreamExt;
use futures::TryStreamExt;
use std::io::Write;
use test_with_tracing::test;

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

// Test: Run raw stdio relay under util-linux script in a task-owned PTY, feeding
//       stdin and gating binary stdout on receiving that exact input.
// Expected: Input is forwarded completely, binary output arrives exactly once,
//       and the exact OSC title command is emitted without parent TTY changes.
#[test]
fn raw_stdio_forwards_input_output_and_title_in_isolated_terminal() {
    const CHILD: &str = "OPENVMM_CONSOLE_RELAY_STDIO_CHILD";
    const INPUT: &[u8] = b"stdin-probe\n";
    const OUTPUT: &[u8] = b"stdout-probe\0\xff\n";
    const TITLE: &str = "raw-console-title-probe";
    const TITLE_COMMAND: &[u8] = b"\x1b]0;raw-console-title-probe\x07";
    if std::env::var_os(CHILD).is_some() {
        let (sender, mut receiver) = mesh::channel::<Vec<u8>>();
        let read = futures::stream::once(async move {
            let mut input = Vec::new();
            while input.len() < INPUT.len() {
                input.extend(receiver.recv().await.unwrap());
            }
            assert_eq!(input, INPUT);
            Ok::<_, std::io::Error>(OUTPUT.to_vec())
        })
        .boxed()
        .into_async_read();
        block_on(relay_stdio(read, InputRecorder(sender), TITLE)).unwrap();
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let quoted_exe = exe.as_os_str().to_str().unwrap().replace('\'', "'\\''");
    let command = format!(
        "'{quoted_exe}' --exact tests::stdio_tests::raw_stdio_forwards_input_output_and_title_in_isolated_terminal --nocapture"
    );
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
        .env(CHILD, "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("raw stdio test requires util-linux script");
    child.stdin.as_mut().unwrap().write_all(INPUT).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output
            .stdout
            .windows(OUTPUT.len())
            .filter(|bytes| *bytes == OUTPUT)
            .count(),
        1
    );
    assert_eq!(
        output
            .stdout
            .windows(TITLE_COMMAND.len())
            .filter(|bytes| *bytes == TITLE_COMMAND)
            .count(),
        1
    );
}

// Test: Run the public socket-to-stdio relay in a script-created child PTY,
//       with a task-owned server replying only after receiving exact input.
// Expected: Public connection setup forwards the complete input and binary
//       response, emits the exact title command, and returns after output EOF.
#[async_test]
async fn public_relay_console_forwards_binary_io_and_title(driver: DefaultDriver) {
    const PATH_ENV: &str = "OPENVMM_CONSOLE_RELAY_PUBLIC_STDIO_PATH";
    const INPUT: &[u8] = b"public-input\n";
    const OUTPUT: &[u8] = b"public-output\0\xff\n";
    const TITLE: &str = "public-console-title";
    const TITLE_COMMAND: &[u8] = b"\x1b]0;public-console-title\x07";
    if let Some(path) = std::env::var_os(PATH_ENV) {
        relay_console(Path::new(&path), TITLE).unwrap();
        return;
    }

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("public.sock");
    let mut listener = PolledSocket::new(&driver, UnixListener::bind(&path).unwrap()).unwrap();
    let exe = std::env::current_exe().unwrap();
    let quoted_exe = exe.as_os_str().to_str().unwrap().replace('\'', "'\\''");
    let command = format!(
        "'{quoted_exe}' --exact tests::stdio_tests::public_relay_console_forwards_binary_io_and_title --nocapture"
    );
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
        .env(PATH_ENV, &path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("public stdio test requires util-linux script");
    child.stdin.as_mut().unwrap().write_all(INPUT).unwrap();
    let (sender, mut receiver) = mesh::channel();
    let waiter = std::thread::spawn(move || {
        let result = child
            .wait_with_output()
            .map(|output| (output.status.success(), output.stdout, output.stderr))
            .map_err(|error| error.to_string());
        sender.send(result);
    });
    let server = async {
        let (stream, _) = listener.accept().await?;
        let mut stream = PolledSocket::new(&driver, stream)?;
        let mut input = [0; INPUT.len()];
        stream.read_exact(&mut input).await?;
        assert_eq!(&input, INPUT);
        stream.write_all(OUTPUT).await?;
        stream.close().await?;
        let mut tail = Vec::new();
        stream.read_to_end(&mut tail).await?;
        assert!(tail.is_empty());
        anyhow::Ok(())
    };
    let completion = async { receiver.recv().await?.map_err(anyhow::Error::msg) };
    let ((), (success, stdout, stderr)) = try_join(server, completion).await.unwrap();
    waiter.join().unwrap();
    assert!(
        success,
        "{} {}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    assert_eq!(
        stdout
            .windows(OUTPUT.len())
            .filter(|bytes| *bytes == OUTPUT)
            .count(),
        1
    );
    assert_eq!(
        stdout
            .windows(TITLE_COMMAND.len())
            .filter(|bytes| *bytes == TITLE_COMMAND)
            .count(),
        1
    );
}
