//! Targeted composition tests: register state alone is not the complete state.
use super::*;

#[test]
fn aliased_store_and_load_preserve_information_in_the_fold() {
    check_aliased_sequence(false);
    check_aliased_sequence(true);
}

fn check_aliased_sequence(scheduled: bool) {
    let pack = if scheduled { schedule } else { sequential };
    // Find a MemScatter that stores y, then a MemLoad that updates that y.
    // The load address must remain independent of the two varied words.
    let mut scatter = Vec::new();
    emit(
        Gadget::MemScatter,
        &STATE,
        &mut SplitMix(0),
        &mut Temps::new(),
        &mut scatter,
    );
    let store = scatter.iter().flatten().find(|s| s.op == St).unwrap();
    let y = store.b;
    let x = scatter.last().unwrap()[0].d;
    let load = (0..64)
        .find_map(|seed| {
            let mut steps = Vec::new();
            emit(
                Gadget::MemLoad,
                &STATE,
                &mut SplitMix(seed),
                &mut Temps::new(),
                &mut steps,
            );
            let target = steps.last().unwrap()[0].d;
            let address = steps[steps.len() - 3][0].a;
            (target == y && address != x && address != y).then_some(steps)
        })
        .expect("a load that aliases the stored word");
    let mut steps = vec![one(Li, MASK, 0, 0, 255)];
    steps.extend(scatter);
    steps.extend(load);
    let mut bundles = pack(&steps);
    bundles.push(crate::bundle(&[Slot::new(Halt, 0, 0, 0, 0)]));
    let program = Program::new(bundles).unwrap();
    let mut vm = Vm::new(&[], 0, program.bundles().len() as u64);
    for r in STATE {
        vm.r[r as usize] = crate::from_lanes([128; LANES]);
    }
    vm.r[y as usize] = crate::from_lanes([7, 11, 19, 23]);
    vm.r[x as usize] = crate::from_lanes([993, 989, 981, 977]);
    vm.run(&program).unwrap();
    // The register outputs coincide, but the stored y still differs.
    for r in STATE {
        let values = lanes(vm.r[r as usize]);
        assert!(values.iter().all(|v| *v == values[0]));
    }
    let stored: Vec<_> = (0..LANES)
        .map(|l| vm.mem[l * MEM_SIZE + 128..l * MEM_SIZE + 132].to_vec())
        .collect();
    for i in 0..LANES {
        for j in i + 1..LANES {
            assert_ne!(stored[i], stored[j]);
        }
    }

    // Run the normal state || fold(scratchpad) epilogue on this state.
    let mut end = Vec::new();
    for (i, r) in STATE.iter().enumerate() {
        end.push(one(St, 0, 0, *r, 64 + 4 * i as i32));
    }
    end.extend([
        one(Li, 10, 0, 0, 96),
        one(Fold, 0, MASK, 10, 0),
        one(Li, 9, 0, 0, 64),
        one(Sha256, 0, 9, 9, 0),
    ]);
    let mut bundles = pack(&end);
    bundles.push(crate::bundle(&[Slot::new(Halt, 0, 0, 0, 0)]));
    let epilogue = Program::new(bundles).unwrap();
    vm.pc = 0;
    vm.halted = false;
    vm.fuel = epilogue.bundles().len() as u64;
    vm.run(&epilogue).unwrap();
    let digests: Vec<_> = (0..LANES)
        .map(|l| vm.mem[l * MEM_SIZE + 64..l * MEM_SIZE + 96].to_vec())
        .collect();
    for i in 0..LANES {
        for j in i + 1..LANES {
            assert_ne!(digests[i], digests[j]);
        }
    }
}
