use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::BLOCK;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReadCacheStats {
    pub capacity: usize,
    pub blocks: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
}

struct Entry {
    data: Box<[u8; BLOCK]>,
    stamp: u64,
}

#[derive(Default)]
pub(crate) struct ReadCache {
    capacity: usize,
    entries: BTreeMap<u32, Entry>,
    recency: BTreeMap<u64, u32>,
    next_stamp: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl ReadCache {
    pub(crate) fn stats(&self) -> ReadCacheStats {
        ReadCacheStats {
            capacity: self.capacity,
            blocks: self.entries.len(),
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
        }
    }

    pub(crate) fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
        while self.entries.len() > capacity {
            self.evict_oldest();
        }
        if capacity == 0 {
            self.recency.clear();
            self.next_stamp = 0;
        }
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.recency.clear();
        self.next_stamp = 0;
    }

    pub(crate) fn remove(&mut self, block: u32) {
        if let Some(entry) = self.entries.remove(&block) {
            self.recency.remove(&entry.stamp);
        }
    }

    pub(crate) fn read(&mut self, block: u32, within: usize, output: &mut [u8]) -> bool {
        if self.capacity == 0 {
            return false;
        }
        if !self.entries.contains_key(&block) {
            self.misses += 1;
            return false;
        }
        self.hits += 1;
        self.touch(block);
        self.copy_present(block, within, output);
        true
    }

    /// Whether `block` is cached, without counting a hit or a miss.
    pub(crate) fn holds(&self, block: u32) -> bool {
        self.entries.contains_key(&block)
    }

    /// Counts a block the caller is about to read from the device without
    /// having asked `read` for it first.
    pub(crate) fn missed(&mut self) {
        if self.capacity != 0 {
            self.misses += 1;
        }
    }

    fn copy_present(&self, block: u32, within: usize, output: &mut [u8]) {
        let entry = &self.entries[&block];
        output.copy_from_slice(&entry.data[within..within + output.len()]);
    }

    pub(crate) fn insert(&mut self, block: u32, bytes: &[u8]) {
        if self.capacity == 0 {
            return;
        }
        debug_assert_eq!(bytes.len(), BLOCK);
        if self.entries.contains_key(&block) {
            self.entries
                .get_mut(&block)
                .unwrap()
                .data
                .copy_from_slice(bytes);
            self.touch(block);
            return;
        }
        while self.entries.len() >= self.capacity {
            self.evict_oldest();
        }
        let mut data = Box::new([0u8; BLOCK]);
        data.copy_from_slice(bytes);
        let stamp = self.stamp();
        self.entries.insert(block, Entry { data, stamp });
        self.recency.insert(stamp, block);
    }

    pub(crate) fn write(&mut self, block: u32, offset: usize, bytes: &[u8]) {
        if self.capacity == 0 {
            return;
        }
        if self.entries.contains_key(&block) {
            self.entries.get_mut(&block).unwrap().data[offset..offset + bytes.len()]
                .copy_from_slice(bytes);
            self.touch(block);
        } else if offset == 0 && bytes.len() == BLOCK {
            self.insert(block, bytes);
        }
    }

    fn touch(&mut self, block: u32) {
        let old = self.entries[&block].stamp;
        self.recency.remove(&old);
        let stamp = self.stamp();
        self.entries.get_mut(&block).unwrap().stamp = stamp;
        self.recency.insert(stamp, block);
    }

    fn evict_oldest(&mut self) {
        let (&stamp, &block) = self.recency.iter().next().unwrap();
        self.recency.remove(&stamp);
        self.entries.remove(&block);
        self.evictions += 1;
    }

    fn stamp(&mut self) -> u64 {
        if self.next_stamp == u64::MAX {
            self.renumber();
        }
        let stamp = self.next_stamp;
        self.next_stamp += 1;
        stamp
    }

    fn renumber(&mut self) {
        let ordered: Vec<u32> = self.recency.values().copied().collect();
        self.recency.clear();
        for (index, block) in ordered.into_iter().enumerate() {
            let stamp = index as u64;
            self.entries.get_mut(&block).unwrap().stamp = stamp;
            self.recency.insert(stamp, block);
        }
        self.next_stamp = self.recency.len() as u64;
    }
}
