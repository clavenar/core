//! A small relevance classifier for two token counts. Positive scores favor
//! greeting text, negative scores favor farewell text, and zero is a tie.
#![no_std]

const EXAMPLES: [([i32; 2], i32); 6] = [
    ([3, 0], 1),
    ([0, 3], -1),
    ([2, 1], 1),
    ([1, 2], -1),
    ([1, 0], 1),
    ([0, 1], -1),
];

// Train a linear perceptron at build time. The portable module contains only
// the learned coefficients and bounded integer inference.
const fn train() -> [i32; 3] {
    let mut weights = [0; 3];
    let mut epoch = 0;
    while epoch < 8 {
        let mut i = 0;
        while i < EXAMPLES.len() {
            let ([greetings, farewells], label) = EXAMPLES[i];
            let score = weights[0] * greetings + weights[1] * farewells + weights[2];
            if label * score <= 0 {
                weights[0] += label * greetings;
                weights[1] += label * farewells;
                weights[2] += label;
            }
            i += 1;
        }
        epoch += 1;
    }
    weights
}

#[unsafe(no_mangle)]
pub extern "C" fn run(greetings: i32, farewells: i32) -> i32 {
    const WEIGHTS: [i32; 3] = train();
    if !(0..=127).contains(&greetings) || !(0..=127).contains(&farewells) {
        return i32::MIN;
    }
    WEIGHTS[0] * greetings + WEIGHTS[1] * farewells + WEIGHTS[2]
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
