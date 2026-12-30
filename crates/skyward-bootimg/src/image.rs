use abootimg_oxide::{binrw::io::Cursor, Header, HeaderV0Versioned, HeaderV3};
use anyhow::{anyhow, bail, ensure, Context, Result};
use sha1::{Digest, Sha1};
use std::fs;
use std::path::Path;

const PAGE: usize = 4096;

/// A boot image split into its header and the sections it carries: the
/// kernel and ramdisk every version has, and the second bootloader, the
/// recovery DTBO and the DTB of the older versions.
pub struct BootImage {
    pub header: Header,
    pub kernel: Vec<u8>,
    pub ramdisk: Vec<u8>,
    /// The second bootloader of a version 0-2 image; empty on 3 and 4.
    pub second: Vec<u8>,
    /// The recovery DTBO of a version 1-2 image; empty on 0, 3 and 4.
    pub recovery_dtbo: Vec<u8>,
    /// The DTB of a version 2 image; empty on the others.
    pub dtb: Vec<u8>,
}

fn section(bytes: &[u8], at: usize, len: u32, what: &str) -> Result<Vec<u8>> {
    let end = at + len as usize;
    bytes.get(at..end).map(<[u8]>::to_vec).ok_or_else(|| anyhow!("{what} runs past the end of the image"))
}

/// The ID a version 0-2 header keeps as SHA-1 over every section and its
/// size: the digest fills the first 20 bytes of the 32-byte field.
fn v0_id(kernel: &[u8], ramdisk: &[u8], second: &[u8], recovery_dtbo: &[u8], dtb: &[u8]) -> Result<[u8; 32]> {
    let mut hasher = Sha1::new();
    for part in [kernel, ramdisk, second, recovery_dtbo, dtb] {
        hasher.update(part);
        let len = u32::try_from(part.len()).context("a boot image section longer than 4 GiB")?;
        hasher.update(len.to_le_bytes());
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out[..digest.len()].copy_from_slice(&digest);
    Ok(out)
}

impl BootImage {
    pub fn read(path: &Path) -> Result<Self> {
        let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        BootImage::parse(&bytes).with_context(|| format!("read {}", path.display()))
    }

    /// The image `bytes` hold, as a partition holds it: the image, then
    /// whatever fills the partition after it. Header versions 0 and 1 are
    /// refused: a recovery is built on a version 2 header's DTB.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        match Header::parse(&mut Cursor::new(bytes)).context("header")? {
            Header::V3(h) => {
                let kernel = section(bytes, HeaderV3::kernel_position(), h.kernel_size, "kernel")?;
                let ramdisk = section(bytes, h.ramdisk_position(), h.ramdisk_size, "ramdisk")?;
                Ok(BootImage { header: Header::V3(h), kernel, ramdisk, second: Vec::new(), recovery_dtbo: Vec::new(), dtb: Vec::new() })
            }
            Header::V0(h) => {
                let HeaderV0Versioned::V2 { recovery_dtbo_size, dtb_size, .. } = h.versioned else {
                    bail!("header version {} has no DTB to build a recovery on", h.header_version());
                };
                let kernel = section(bytes, h.kernel_position(), h.kernel_size, "kernel")?;
                let ramdisk = section(bytes, h.ramdisk_position(), h.ramdisk_size, "ramdisk")?;
                let second = section(bytes, h.second_bootloader_position(), h.second_bootloader_size, "second bootloader")?;
                let recovery_dtbo = section(bytes, h.recovery_dtbo_position(), recovery_dtbo_size, "recovery DTBO")?;
                let dtb = section(bytes, h.dtb_position().context("a version 2 header has a DTB position")?, dtb_size, "DTB")?;
                Ok(BootImage { header: Header::V0(h), kernel, ramdisk, second, recovery_dtbo, dtb })
            }
        }
    }

    /// Replace the command line a version 2 header carries. The bootloader
    /// reads the first 512 bytes and the extended part after them; this
    /// packer writes only the first and leaves the rest empty.
    pub fn set_cmdline(&mut self, cmdline: &str) -> Result<()> {
        let bytes = cmdline.as_bytes();
        ensure!(bytes.len() < 512, "the command line is {} bytes, more than a boot header's first part keeps", bytes.len());
        match &mut self.header {
            Header::V0(header) => {
                let mut line = [0u8; 512 + 1024];
                line[..bytes.len()].copy_from_slice(bytes);
                header.cmdline = Box::new(line);
                Ok(())
            }
            _ => bail!("only a version 2 boot image carries the command line this packer sets"),
        }
    }

    /// The image with sizes taken from its parts. A version 4 header keeps its
    /// version but carries no boot signature; unlocked bootloaders do not ask
    /// for one.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        match &self.header {
            Header::V3(header) => {
                let mut header = header.clone();
                header.kernel_size = u32::try_from(self.kernel.len()).context("kernel size")?;
                header.ramdisk_size = u32::try_from(self.ramdisk.len()).context("ramdisk size")?;
                header.v4_signature_size = header.v4_signature_size.map(|_| 0);
                Header::V3(header).write(&mut out).context("write header")?;
                pad(&mut out, PAGE);
                out.extend_from_slice(&self.kernel);
                pad(&mut out, PAGE);
                out.extend_from_slice(&self.ramdisk);
                pad(&mut out, PAGE);
            }
            Header::V0(header) => {
                let mut header = header.clone();
                ensure!(header.header_version() == 2, "header version {} has no DTB to build a recovery on", header.header_version());
                let page = usize::try_from(header.page_size).context("page size")?;
                ensure!(page != 0 && page.is_power_of_two(), "page size {page} is not a power of two");
                // The header points at the recovery DTBO from the start of
                // the image; it moves when the kernel or ramdisk do.
                let dtbo_at = page + up_to(self.kernel.len(), page) + up_to(self.ramdisk.len(), page) + up_to(self.second.len(), page);
                let HeaderV0Versioned::V2 { recovery_dtbo_size, recovery_dtbo_addr, dtb_size, .. } = &mut header.versioned else { unreachable!() };
                header.kernel_size = u32::try_from(self.kernel.len()).context("kernel size")?;
                header.ramdisk_size = u32::try_from(self.ramdisk.len()).context("ramdisk size")?;
                header.second_bootloader_size = u32::try_from(self.second.len()).context("second bootloader size")?;
                *recovery_dtbo_size = u32::try_from(self.recovery_dtbo.len()).context("recovery DTBO size")?;
                *recovery_dtbo_addr = u64::try_from(dtbo_at).context("recovery DTBO offset")?;
                *dtb_size = u32::try_from(self.dtb.len()).context("DTB size")?;
                header.hash_digest = v0_id(&self.kernel, &self.ramdisk, &self.second, &self.recovery_dtbo, &self.dtb)?;
                Header::V0(header).write(&mut out).context("write header")?;
                pad(&mut out, page);
                out.extend_from_slice(&self.kernel);
                pad(&mut out, page);
                out.extend_from_slice(&self.ramdisk);
                pad(&mut out, page);
                out.extend_from_slice(&self.second);
                pad(&mut out, page);
                out.extend_from_slice(&self.recovery_dtbo);
                pad(&mut out, page);
                out.extend_from_slice(&self.dtb);
                pad(&mut out, page);
            }
        }
        Ok(out)
    }
}

fn pad(out: &mut Vec<u8>, page: usize) {
    out.resize(out.len().div_ceil(page) * page, 0);
}

fn up_to(len: usize, page: usize) -> usize {
    len.div_ceil(page) * page
}
