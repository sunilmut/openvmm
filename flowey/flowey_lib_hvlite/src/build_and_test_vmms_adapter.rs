// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Builds and tests the OpenVMM VMMS adapter DLL with a C ABI consumer.

use crate::common::CommonProfile;
use crate::common::CommonTriple;
use crate::run_cargo_build::CargoBuildOutput;
use flowey::node::prelude::*;
use flowey_lib_common::run_cargo_build::CargoCrateType;

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub enum VmmsAdapterOutput {
    WindowsDynamicLib {
        #[serde(rename = "openvmm_vmms_adapter.dll")]
        dll: PathBuf,
        #[serde(rename = "openvmm_vmms_adapter.dll.lib")]
        dll_lib: PathBuf,
        #[serde(rename = "openvmm_vmms_adapter.pdb")]
        pdb: PathBuf,
    },
}

impl Artifact for VmmsAdapterOutput {}

flowey_request! {
    pub struct Request {
        pub target: CommonTriple,
        pub profile: CommonProfile,
        pub vmms_adapter: WriteVar<VmmsAdapterOutput>,
    }
}

new_simple_flow_node!(struct Node);

impl SimpleFlowNode for Node {
    type Request = Request;

    fn imports(ctx: &mut ImportCtx<'_>) {
        ctx.import::<crate::run_cargo_build::Node>();
        ctx.import::<crate::git_checkout_openvmm_repo::Node>();
        ctx.import::<flowey_lib_common::install_dist_pkg::Node>();
    }

    fn process_request(request: Self::Request, ctx: &mut NodeCtx<'_>) -> anyhow::Result<()> {
        let Request {
            target,
            profile,
            vmms_adapter,
        } = request;

        let output = ctx.reqv(|v| crate::run_cargo_build::Request {
            crate_name: "openvmm_vmms_adapter".into(),
            out_name: "openvmm_vmms_adapter".into(),
            crate_type: CargoCrateType::DynamicLib,
            profile: profile.into(),
            features: Default::default(),
            target: target.as_triple(),
            no_split_dbg_info: false,
            extra_env: None,
            pre_build_deps: Vec::new(),
            output: v,
        });

        let built_adapter = ctx.emit_minor_rust_stepv("check built VMMS adapter", |ctx| {
            let output = output.claim(ctx);
            move |rt| match rt.read(output) {
                CargoBuildOutput::WindowsDynamicLib { dll, dll_lib, pdb } => {
                    VmmsAdapterOutput::WindowsDynamicLib { dll, dll_lib, pdb }
                }
                _ => unreachable!("VMMS adapter must build as a Windows DLL"),
            }
        });

        let did_test = if matches!(
            &target.as_triple().architecture,
            target_lexicon::Architecture::X86_64
        ) && matches!(ctx.arch(), FlowArch::X86_64)
            && matches!(ctx.platform(), FlowPlatform::Windows)
        {
            let clang_installed =
                ctx.reqv(|v| flowey_lib_common::install_dist_pkg::Request::Install {
                    package_names: vec!["clang".into()],
                    done: v,
                });
            let openvmm_repo_path = ctx.reqv(crate::git_checkout_openvmm_repo::req::GetRepoDir);

            ctx.emit_rust_step("test VMMS adapter C ABI consumer", |ctx| {
                clang_installed.claim(ctx);
                let built_adapter = built_adapter.clone().claim(ctx);
                let openvmm_repo_path = openvmm_repo_path.claim(ctx);

                move |rt| {
                    anyhow::ensure!(
                        which::which("clang").is_ok(),
                        "clang is required to run the VMMS adapter C ABI consumer"
                    );

                    let openvmm_repo_path = rt.read(openvmm_repo_path);
                    let VmmsAdapterOutput::WindowsDynamicLib {
                        dll,
                        dll_lib,
                        pdb: _,
                    } = rt.read(built_adapter);
                    let crate_path =
                        openvmm_repo_path.join("openvmm/openvmm_vmms_adapter");
                    let c_consumer = crate_path.join("examples/abi_consumer.c");
                    let include_dir = crate_path.join("include");

                    fs_err::copy(dll, "openvmm_vmms_adapter.dll")?;
                    fs_err::copy(dll_lib, "openvmm_vmms_adapter.dll.lib")?;

                    flowey::shell_cmd!(
                        rt,
                        "clang {c_consumer} -I {include_dir} -o openvmm_vmms_adapter_abi_test.exe -l openvmm_vmms_adapter.dll"
                    )
                    .run()?;
                    flowey::shell_cmd!(rt, "./openvmm_vmms_adapter_abi_test.exe").run()?;

                    Ok(())
                }
            })
        } else {
            ReadVar::from_static(()).into_side_effect()
        };

        ctx.emit_minor_rust_step("report built VMMS adapter", |ctx| {
            did_test.claim(ctx);
            let built_adapter = built_adapter.claim(ctx);
            let vmms_adapter = vmms_adapter.claim(ctx);
            move |rt| {
                let built_adapter = rt.read(built_adapter);
                rt.write(vmms_adapter, &built_adapter);
            }
        });

        Ok(())
    }
}
