// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Persistent reservation support

use super::Namespace;
use super::map_disk_error;
use crate::error::NvmeError;
use crate::prp::PrpRange;
use crate::spec;
use crate::spec::nvm;
use disk_backend::pr::PersistentReservation;
use nvme_common::to_nvme_reservation_type;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

impl Namespace {
    pub(super) async fn reservation_register(
        &self,
        pr: &dyn PersistentReservation,
        command: &spec::Command,
    ) -> Result<(), NvmeError> {
        let cdw10 = nvm::Cdw10ReservationRegister::from(command.cdw10);
        let mut data = nvm::ReservationRegister::new_zeroed();
        let range = PrpRange::parse(&self.mem, size_of_val(&data), command.dptr)?;
        range.read(&self.mem, data.as_mut_bytes())?;

        let current_key = (!cdw10.iekey()).then_some(data.crkey);
        let ptpl = if pr.capabilities().persist_through_power_loss {
            match nvm::ChangePersistThroughPowerLoss(cdw10.cptpl()) {
                nvm::ChangePersistThroughPowerLoss::NO_CHANGE => None,
                nvm::ChangePersistThroughPowerLoss::CLEAR => Some(false),
                nvm::ChangePersistThroughPowerLoss::SET => Some(true),
                _ => return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into()),
            }
        } else {
            None
        };

        match nvm::ReservationRegisterAction(cdw10.rrega()) {
            nvm::ReservationRegisterAction::REGISTER => {
                pr.register(None, data.nrkey, ptpl)
                    .await
                    .map_err(map_disk_error)?;
            }
            nvm::ReservationRegisterAction::UNREGISTER => {
                pr.register(current_key, 0, ptpl)
                    .await
                    .map_err(map_disk_error)?;
            }
            nvm::ReservationRegisterAction::REPLACE => {
                pr.register(current_key, data.nrkey, ptpl)
                    .await
                    .map_err(map_disk_error)?;
            }
            action => {
                tracelimit::warn_ratelimited!(?action, "unsupported reservation register action");
                return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
            }
        }
        Ok(())
    }

    pub(super) async fn reservation_report(
        &self,
        pr: &dyn PersistentReservation,
        command: &spec::Command,
    ) -> Result<(), NvmeError> {
        let cdw10 = nvm::Cdw10ReservationReport::from(command.cdw10);
        let cdw11 = nvm::Cdw11ReservationReport::from(command.cdw11);
        let max_len = (u64::from(cdw10.numd_z()) + 1) * 4;

        let report = pr.report().await.map_err(map_disk_error)?;

        let report_header = nvm::ReservationReportExtended {
            report: nvm::ReservationReport {
                generation: report.generation,
                rtype: report
                    .reservation_type
                    .map_or(nvm::ReservationType(0), to_nvme_reservation_type),
                regctl: (report.controllers.len() as u16).into(),
                ptpls: 0,
                ..FromZeros::new_zeroed()
            },
            ..FromZeros::new_zeroed()
        };

        let controllers = report.controllers.iter().map(|controller| {
            let mut hostid = [0; 16];
            let hostid_len = controller.host_id.len().min(hostid.len());
            hostid[..hostid_len].copy_from_slice(&controller.host_id[..hostid_len]);
            nvm::RegisteredControllerExtended {
                cntlid: controller.controller_id,
                rcsts: nvm::ReservationStatus::new()
                    .with_holds_reservation(controller.holds_reservation),
                hostid,
                rkey: controller.key,
                ..FromZeros::new_zeroed()
            }
        });

        let mut data;
        if cdw11.eds() {
            data = report_header.as_bytes().to_vec();
            for controller in controllers {
                data.extend(controller.as_bytes());
            }
        } else {
            data = report_header.report.as_bytes().to_vec();
            for controller in controllers {
                data.extend(
                    nvm::RegisteredController {
                        cntlid: controller.cntlid,
                        rcsts: controller.rcsts,
                        hostid: controller.hostid[..8].try_into().unwrap(),
                        rkey: controller.rkey,
                        ..FromZeros::new_zeroed()
                    }
                    .as_bytes(),
                );
            }
        };

        let transfer_len = data.len().min(max_len.try_into().unwrap_or(usize::MAX));
        let range = PrpRange::parse(&self.mem, transfer_len, command.dptr)?;
        range.write(&self.mem, &data[..transfer_len])?;
        Ok(())
    }

    pub(super) async fn reservation_acquire(
        &self,
        pr: &dyn PersistentReservation,
        command: &spec::Command,
    ) -> Result<(), NvmeError> {
        let cdw10 = nvm::Cdw10ReservationAcquire::from(command.cdw10);
        let mut data = nvm::ReservationAcquire::new_zeroed();
        let range = PrpRange::parse(&self.mem, size_of_val(&data), command.dptr)?;
        range.read(&self.mem, data.as_mut_bytes())?;

        // According to the spec, this is never to be set.
        if cdw10.iekey() {
            return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
        }

        let reservation_type = from_nvme_reservation_type(cdw10.rtype())?;
        match nvm::ReservationAcquireAction(cdw10.racqa()) {
            nvm::ReservationAcquireAction::ACQUIRE => {
                pr.reserve(data.crkey, reservation_type)
                    .await
                    .map_err(map_disk_error)?;
            }
            nvm::ReservationAcquireAction::PREEMPT => {
                pr.preempt(data.crkey, data.prkey, reservation_type, false)
                    .await
                    .map_err(map_disk_error)?;
            }
            nvm::ReservationAcquireAction::PREEMPT_AND_ABORT => {
                pr.preempt(data.crkey, data.prkey, reservation_type, true)
                    .await
                    .map_err(map_disk_error)?;
            }
            action => {
                tracelimit::warn_ratelimited!(?action, "unsupported reservation acquire action");
                return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
            }
        }

        Ok(())
    }

    pub(super) async fn reservation_release(
        &self,
        pr: &dyn PersistentReservation,
        command: &spec::Command,
    ) -> Result<(), NvmeError> {
        let cdw10 = nvm::Cdw10ReservationRelease::from(command.cdw10);
        let mut data = nvm::ReservationRelease::new_zeroed();
        let range = PrpRange::parse(&self.mem, size_of_val(&data), command.dptr)?;
        range.read(&self.mem, data.as_mut_bytes())?;

        // According to the spec, this is never to be set.
        if cdw10.iekey() {
            return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
        }

        match nvm::ReservationReleaseAction(cdw10.rrela()) {
            nvm::ReservationReleaseAction::RELEASE => pr
                .release(data.crkey, from_nvme_reservation_type(cdw10.rtype())?)
                .await
                .map_err(map_disk_error)?,
            nvm::ReservationReleaseAction::CLEAR => {
                pr.clear(data.crkey).await.map_err(map_disk_error)?
            }
            action => {
                tracelimit::warn_ratelimited!(?action, "unsupported reservation release action");
                return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
            }
        }

        Ok(())
    }

    pub(super) async fn get_reservation_persistence(
        &self,
        pr: &dyn PersistentReservation,
    ) -> Result<nvme_spec::Cdw11FeatureReservationPersistence, NvmeError> {
        let report = pr.report().await.map_err(map_disk_error)?;
        Ok(nvme_spec::Cdw11FeatureReservationPersistence::new()
            .with_ptpl(report.persist_through_power_loss))
    }
}

fn from_nvme_reservation_type(
    nvme_type: u8,
) -> Result<disk_backend::pr::ReservationType, NvmeError> {
    let reservation_type = nvm::ReservationType(nvme_type);
    nvme_common::from_nvme_reservation_type(reservation_type)
        .map_err(|err| NvmeError::new(spec::Status::INVALID_FIELD_IN_COMMAND, err))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PAGE_SIZE;
    use disk_backend::Disk;
    use disk_backend::pr::ReservationType;
    use disk_prwrap::DiskWithReservations;
    use disklayer_ram::ram_disk;
    use guestmem::GuestMemory;
    use pal_async::async_test;
    use zerocopy::FromBytes;

    const DATA_GPA: u64 = 0x1000;
    const MAX_TRANSFER: usize = 64 * 1024;
    const SENTINEL: u8 = 0xa5;

    async fn setup_reserved_namespace() -> (GuestMemory, Namespace) {
        let mem = GuestMemory::allocate(PAGE_SIZE * 4);
        let disk = Disk::new(DiskWithReservations::new(
            ram_disk(PAGE_SIZE as u64, false).unwrap(),
        ))
        .unwrap();
        let pr = disk.pr().unwrap();
        pr.register(None, 0x1122_3344_5566_7788, None)
            .await
            .unwrap();
        pr.reserve(0x1122_3344_5566_7788, ReservationType::WriteExclusive)
            .await
            .unwrap();
        let ns = Namespace::new(mem.clone(), 1, disk);
        (mem, ns)
    }

    fn report_command(numd_z: u32, eds: bool) -> spec::Command {
        spec::Command {
            cdw0: spec::Cdw0::new().with_opcode(nvm::NvmOpcode::RESERVATION_REPORT.0),
            nsid: 1,
            dptr: [DATA_GPA, 0],
            cdw10: nvm::Cdw10ReservationReport::new()
                .with_numd_z(numd_z)
                .into(),
            cdw11: nvm::Cdw11ReservationReport::new().with_eds(eds).into(),
            ..FromZeros::new_zeroed()
        }
    }

    // Test: Request standard and extended reservation reports at short,
    //       mid-structure, and full transfer lengths.
    // Expected: Each command succeeds, writes exact prefix bytes, and leaves
    //       subsequent guest memory untouched.
    #[async_test]
    async fn reservation_report_truncates_to_requested_transfer_length() {
        let (mem, ns) = setup_reserved_namespace().await;

        for (eds, header_len, controller_len) in [
            (
                false,
                size_of::<nvm::ReservationReport>(),
                size_of::<nvm::RegisteredController>(),
            ),
            (
                true,
                size_of::<nvm::ReservationReportExtended>(),
                size_of::<nvm::RegisteredControllerExtended>(),
            ),
        ] {
            let full_len = header_len + controller_len;
            let buf_len = full_len + 16;

            // Capture the full report and verify its key fields.
            mem.fill_at(DATA_GPA, SENTINEL, buf_len).unwrap();
            let full_cmd = report_command((full_len / 4 - 1) as u32, eds);
            ns.nvm_command(MAX_TRANSFER, &full_cmd).await.unwrap();

            let mut full_buf = vec![0u8; buf_len];
            mem.read_at(DATA_GPA, &mut full_buf).unwrap();
            let expected = &full_buf[..full_len];
            assert!(full_buf[full_len..].iter().all(|&b| b == SENTINEL));

            let (hdr, _) = nvm::ReservationReport::read_from_prefix(expected).unwrap();
            assert_ne!(hdr.generation, 0);
            assert_eq!(hdr.rtype, nvm::ReservationType::WRITE_EXCLUSIVE);
            assert_eq!(hdr.regctl.get(), 1);

            // Check lengths smaller than header, exact header, between header
            // and controller end, and full length.
            for req_len in [4, 12, header_len, header_len + 8, full_len] {
                mem.fill_at(DATA_GPA, SENTINEL, buf_len).unwrap();
                let cmd = report_command((req_len / 4 - 1) as u32, eds);
                ns.nvm_command(MAX_TRANSFER, &cmd).await.unwrap();

                let mut actual = vec![0u8; buf_len];
                mem.read_at(DATA_GPA, &mut actual).unwrap();
                assert_eq!(&actual[..req_len], &expected[..req_len]);
                assert!(actual[req_len..].iter().all(|&b| b == SENTINEL));
            }
        }
    }

    // Test: Request reservation report with NUMD set to u32::MAX.
    // Expected: No overflow or oversized PRP parse; full report is written.
    #[async_test]
    async fn reservation_report_handles_max_numd_without_overflow() {
        let (mem, ns) = setup_reserved_namespace().await;
        let full_len = size_of::<nvm::ReservationReport>() + size_of::<nvm::RegisteredController>();
        let buf_len = full_len + 16;

        mem.fill_at(DATA_GPA, SENTINEL, buf_len).unwrap();
        let full_cmd = report_command((full_len / 4 - 1) as u32, false);
        ns.nvm_command(MAX_TRANSFER, &full_cmd).await.unwrap();
        let mut expected = vec![0u8; full_len];
        mem.read_at(DATA_GPA, &mut expected).unwrap();

        mem.fill_at(DATA_GPA, SENTINEL, buf_len).unwrap();
        let mut max_cmd = report_command(u32::MAX, false);
        max_cmd.dptr[1] = 0xdead_0000;
        ns.nvm_command(MAX_TRANSFER, &max_cmd).await.unwrap();

        let mut actual = vec![0u8; buf_len];
        mem.read_at(DATA_GPA, &mut actual).unwrap();
        assert_eq!(&actual[..full_len], expected.as_slice());
        assert!(actual[full_len..].iter().all(|&b| b == SENTINEL));
    }
}
