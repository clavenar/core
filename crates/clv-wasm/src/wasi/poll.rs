use super::{
    BADF, FAULT, FD_POLL, FD_READ, FD_WRITE, INVAL, NOSPC, Preopen, STDIN_FD, STDOUT_FD, SUCCESS,
    SealedInput, Stdout, clock_unavailable,
};
use crate::{Error, Fuel, Memory};

const MAX_SUBSCRIPTIONS: usize = 4;
const SUBSCRIPTION_BYTES: usize = 48;
const EVENT_BYTES: usize = 32;
const CLOCK: u8 = 0;
const READ: u8 = 1;
const WRITE: u8 = 2;

pub(super) fn poll_oneoff(
    [subscriptions, events, count, result]: [i32; 4],
    stdin: Option<&SealedInput<'_>>,
    stdout: Option<&Stdout>,
    preopen: Option<&Preopen<'_>>,
    memory: &mut Memory,
    fuel: &mut Fuel,
) -> Result<i32, Error> {
    let count = count as u32 as usize;
    if !(1..=MAX_SUBSCRIPTIONS).contains(&count) {
        return Ok(INVAL);
    }
    let ranges = [
        (subscriptions, count * SUBSCRIPTION_BYTES),
        (events, count * EVENT_BYTES),
        (result, size_of::<u32>()),
    ];
    if ranges
        .iter()
        .any(|&(address, length)| memory.check_range(address as u32, length).is_err())
    {
        return Ok(FAULT);
    }
    let mut buffer = [0; MAX_SUBSCRIPTIONS * EVENT_BYTES];
    let output = &mut buffer[..count * EVENT_BYTES];
    let mut subscription = [0; SUBSCRIPTION_BYTES];
    for (index, event) in output.chunks_exact_mut(EVENT_BYTES).enumerate() {
        memory.read(
            subscriptions as u32,
            (index * SUBSCRIPTION_BYTES) as u32,
            &mut subscription,
        )?;
        let kind = subscription[8];
        let target = i32::from_le_bytes(
            subscription[16..20]
                .try_into()
                .expect("subscription resource"),
        );
        let (error, available) = match kind {
            CLOCK => (clock_unavailable(target), 0),
            READ | WRITE => stream_event(target, kind, stdin, stdout, preopen),
            _ => return Ok(INVAL),
        };
        event[..8].copy_from_slice(&subscription[..8]);
        event[8..10].copy_from_slice(&(error as u16).to_le_bytes());
        event[10] = kind;
        event[16..24].copy_from_slice(&available.to_le_bytes());
    }
    fuel.charge(ranges.into_iter().map(|(_, length)| length).sum())?;
    memory.write(events as u32, 0, output)?;
    memory.write(result as u32, 0, &(count as u32).to_le_bytes())?;
    Ok(SUCCESS)
}

fn stream_event(
    fd: i32,
    kind: u8,
    stdin: Option<&SealedInput<'_>>,
    stdout: Option<&Stdout>,
    preopen: Option<&Preopen<'_>>,
) -> (i32, u64) {
    let stream = if fd == STDOUT_FD {
        stdout.map(|output| (&output.descriptor, (output.capacity - output.length) as u64))
    } else {
        let input = match fd {
            STDIN_FD => stdin,
            _ => preopen.and_then(|directory| directory.input(fd)),
        };
        input.map(|input| {
            (
                &input.descriptor,
                (input.bytes.len() as u64).saturating_sub(input.position),
            )
        })
    };
    let Some((descriptor, available)) = stream else {
        return (BADF, 0);
    };
    let right = if kind == READ { FD_READ } else { FD_WRITE };
    let status = descriptor.status(FD_POLL | right);
    if status != SUCCESS {
        (status, 0)
    } else if kind == WRITE && available == 0 {
        (NOSPC, 0)
    } else {
        (SUCCESS, available)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        MemoryLimits,
        wasi::{NOTCAPABLE, NOTSUP},
    };

    #[test]
    fn polling_reports_available_bytes_and_meters_whole_records() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        let mut input = SealedInput::new(b"ABC").unwrap();
        input.position = 2;
        let output = Stdout::new(6);
        let mut subscription = [0; SUBSCRIPTION_BYTES];
        subscription[0] = 9;
        subscription[8] = READ;
        memory.write(0, 0, &subscription).unwrap();
        subscription[0] = 11;
        subscription[8] = WRITE;
        subscription[16] = STDOUT_FD as u8;
        memory
            .write(0, SUBSCRIPTION_BYTES as u32, &subscription)
            .unwrap();

        let args = [0, 128, 2, 192];
        let mut short_fuel = Fuel::new(163).unwrap();
        assert_eq!(
            poll_oneoff(
                args,
                Some(&input),
                Some(&output),
                None,
                &mut memory,
                &mut short_fuel
            ),
            Err(Error::FuelExhausted),
        );
        let mut event = [255; EVENT_BYTES];
        memory.read(128, 0, &mut event).unwrap();
        assert_eq!(event, [0; EVENT_BYTES]);

        let mut fuel = Fuel::new(164).unwrap();
        assert_eq!(
            poll_oneoff(
                args,
                Some(&input),
                Some(&output),
                None,
                &mut memory,
                &mut fuel
            ),
            Ok(SUCCESS),
        );
        memory.read(128, 0, &mut event).unwrap();
        assert_eq!((event[0], event[10], event[16]), (9, READ, 1));
        memory.read(160, 0, &mut event).unwrap();
        assert_eq!((event[0], event[10], event[16]), (11, WRITE, 6));
        assert_eq!(fuel.remaining(), 0);
        assert_eq!(input.position, 2);

        assert_eq!(input.descriptor.attenuate(FD_READ, 0), SUCCESS);
        assert_eq!(
            stream_event(STDIN_FD, READ, Some(&input), None, None),
            (NOTCAPABLE, 0)
        );
        assert_eq!(stream_event(STDOUT_FD, WRITE, None, None, None), (BADF, 0));
    }

    #[test]
    fn polling_validates_ranges_and_reports_an_unsupported_clock() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        let mut fuel = Fuel::new(84).unwrap();
        assert_eq!(
            poll_oneoff([0, 64, 0, 96], None, None, None, &mut memory, &mut fuel),
            Ok(INVAL)
        );
        assert_eq!(
            poll_oneoff([0, -1, 1, 96], None, None, None, &mut memory, &mut fuel),
            Ok(FAULT)
        );
        for (clock, expected) in [(0u32, NOTSUP), (4, INVAL)] {
            let mut fuel = Fuel::new(84).unwrap();
            memory.write(16, 0, &clock.to_le_bytes()).unwrap();
            assert_eq!(
                poll_oneoff([0, 64, 1, 96], None, None, None, &mut memory, &mut fuel),
                Ok(SUCCESS)
            );
            let mut event = [0; EVENT_BYTES];
            memory.read(64, 0, &mut event).unwrap();
            assert_eq!(
                u16::from_le_bytes(event[8..10].try_into().unwrap()),
                expected as u16
            );
            assert_eq!(event[10], CLOCK);
            assert_eq!(fuel.remaining(), 0);
        }
    }
}
