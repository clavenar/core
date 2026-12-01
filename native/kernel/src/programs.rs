use clv_abi::agent::SHA256_BYTES;
use clv_abi::tool::{FILE_TOOLS, ToolId};
use clv_abi::{PROGRAMS, Program, USER_IMAGE_MAX_BYTES};

use crate::image_limits::{
    ECHO_IMAGE_MAX_BYTES, GREP_IMAGE_MAX_BYTES, NETD_IMAGE_MAX_BYTES, SHELL_IMAGE_MAX_BYTES,
};

static TOOL_IMAGE_HASHES: [[u8; SHA256_BYTES]; FILE_TOOLS.len()] =
    include!(concat!(env!("OUT_DIR"), "/tool-image-hashes.rs"));

pub(crate) fn file_tool(id: ToolId) -> Option<(Program, &'static [u8; SHA256_BYTES])> {
    FILE_TOOLS
        .iter()
        .zip(&TOOL_IMAGE_HASHES)
        .find(|(tool, _)| tool.id == id)
        .map(|(tool, digest)| (tool.program, digest))
}

pub(crate) const INITIAL_TASK_INDEX: usize = task_index(Program::Hello);
pub(crate) const SHELL_TASK_INDEX: usize = 1;
// The built-in commands and shell precede the netd and external images.
pub(crate) const EXTERNAL_FILE_NAMES: [&[u8]; 2] = [b"external.elf", b"external2.elf"];
pub(crate) const EXTERNAL_IMAGE_COUNT: usize = EXTERNAL_FILE_NAMES.len();
const COMMAND_IMAGE_COUNT: usize = 1 + PROGRAMS.len() - EXTERNAL_IMAGE_COUNT;
const NETD_IMAGE_INDEX: usize = COMMAND_IMAGE_COUNT;
pub(crate) const EXTERNAL_IMAGE_INDEX: usize = NETD_IMAGE_INDEX + 1;
pub(crate) const BOOT_IMAGE_COUNT: usize = EXTERNAL_IMAGE_INDEX + EXTERNAL_IMAGE_COUNT;
pub(crate) const ECHO_REPORT_TASK_INDEX: usize = COMMAND_IMAGE_COUNT;
pub(crate) const GOAL_MONITOR_TASK_INDEX: usize = ECHO_REPORT_TASK_INDEX + 1;
pub(crate) const NETD_TASK_INDEX: usize = GOAL_MONITOR_TASK_INDEX + 1;
const EXTERNAL_TASK_INDEX: usize = NETD_TASK_INDEX + 1;
pub(crate) const TASK_COUNT: usize = EXTERNAL_TASK_INDEX + EXTERNAL_IMAGE_COUNT;
const SHELL_STACK_PAGES: usize = 2;
const AGENT_STACK_PAGES: usize = 2;
// TLS certificate verification uses the most stack when both probes are built.
const NETD_STACK_PAGES: usize = if cfg!(feature = "tls-probe") {
    24
} else if cfg!(feature = "http-probe") {
    6
} else {
    4
};
pub(crate) const STACK_PAGE_COUNT: usize = {
    let mut total = 0;
    let mut task = 0;
    while task < TASK_COUNT {
        total += task_stack_pages(task);
        task += 1;
    }
    total
};

/// The boot shell occupies task 2, between the original hello and echo slots.
pub(crate) const fn task_index(program: Program) -> usize {
    if let Some(slot) = program.external_slot() {
        return EXTERNAL_TASK_INDEX + slot;
    }
    let mut selector = program as usize;
    if selector > Program::External2 as usize {
        selector -= EXTERNAL_IMAGE_COUNT;
    }
    if selector < SHELL_TASK_INDEX {
        selector
    } else {
        selector + 1
    }
}

pub(crate) const fn task_image_index(task: usize) -> usize {
    match task {
        ECHO_REPORT_TASK_INDEX | GOAL_MONITOR_TASK_INDEX => task_index(Program::Echo),
        NETD_TASK_INDEX => NETD_IMAGE_INDEX,
        index if index >= EXTERNAL_TASK_INDEX => EXTERNAL_IMAGE_INDEX + index - EXTERNAL_TASK_INDEX,
        _ => task,
    }
}

pub(crate) const fn task_stack_pages(task: usize) -> usize {
    match task {
        SHELL_TASK_INDEX => SHELL_STACK_PAGES,
        INITIAL_TASK_INDEX => AGENT_STACK_PAGES,
        NETD_TASK_INDEX => NETD_STACK_PAGES,
        index if index >= EXTERNAL_TASK_INDEX => AGENT_STACK_PAGES,
        _ => 1,
    }
}

#[derive(Clone, Copy)]
pub(crate) struct BootImage {
    pub(crate) name: &'static str,
    pub(crate) elf: Option<&'static [u8]>,
    pub(crate) max_bytes: usize,
}

pub(crate) const BOOT_IMAGES: [BootImage; BOOT_IMAGE_COUNT] = {
    let tools: [Option<&[u8]>; PROGRAMS.len()] =
        include!(concat!(env!("OUT_DIR"), "/program-images.rs"));
    let mut images = [BootImage {
        name: "shell",
        elf: Some(include_bytes!(concat!(env!("OUT_DIR"), "/shell.elf"))),
        max_bytes: SHELL_IMAGE_MAX_BYTES,
    }; BOOT_IMAGE_COUNT];
    let mut i = 0;
    while i < PROGRAMS.len() {
        let (program, name) = PROGRAMS[i];
        images[task_image_index(task_index(program))] = BootImage {
            name,
            elf: tools[i],
            max_bytes: match program {
                Program::Echo => ECHO_IMAGE_MAX_BYTES,
                Program::Grep => GREP_IMAGE_MAX_BYTES,
                _ => USER_IMAGE_MAX_BYTES,
            },
        };
        i += 1;
    }
    images[NETD_IMAGE_INDEX] = BootImage {
        name: "netd",
        elf: Some(include_bytes!(concat!(env!("OUT_DIR"), "/netd.elf"))),
        max_bytes: NETD_IMAGE_MAX_BYTES,
    };
    images
};
