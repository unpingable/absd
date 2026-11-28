//! Allocation-free kernel lease metadata shared by runtime and FSD.
//! Decoding verifies syntax only. Identifiers and returned bytes grant no
//! authority; kernel operations still resolve exact process-local capabilities.
/// Kernel-derived target metadata. These bytes are identifiers, never handles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target([u64; 6]);
impl Target {
    pub fn from_words(words:[u64;6])->Result<Self,i64> {
        if words[0]==0 || words[1]==0 || words[0]==words[1] || words[2]==0
            || words[3]>=6 || words[4]==0 || words[5]==0 {return Err(-22);}
        Ok(Self(words))
    }
    pub fn words(self) -> [u64; 6] { self.0 }
}

/// A version 1 reference is scoped metadata, not a handle or standalone grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reservation([u64; 2]);
impl Reservation {
    pub fn from_words(words: [u64; 2]) -> Result<Self, i64> {
        if words[0] >= 48 || words[1] == 0 { return Err(-22); }
        Ok(Self(words))
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, i64> {
        if bytes.len() != 16 { return Err(-22); }
        Self::from_words([u64::from_le_bytes(bytes[..8].try_into().unwrap()),
            u64::from_le_bytes(bytes[8..].try_into().unwrap())])
    }
    pub fn words(self) -> [u64; 2] { self.0 }
    pub fn to_bytes(self) -> [u8; 16] {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&self.0[0].to_le_bytes());
        bytes[8..].copy_from_slice(&self.0[1].to_le_bytes());
        bytes
    }
}

/// The kernel reported a row that has not committed as fenced. The kernel
/// contract forbids it (diag-231 H1a); no `LeaseStatus` is ever built from it.
/// Distinct from -22 so FSD records it as a contract violation, not malformed bytes.
pub const PRE_COMMIT_FENCED:i64=-71;

/// Version 1 status metadata. Parsing establishes syntax, never scoped authority.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct LeaseStatus([u64;32]);
impl LeaseStatus {
    pub fn from_words(w:[u64;32])->Result<Self,i64> {
        Reservation::from_words([w[0],w[1]])?;
        if w[2]==0 || w[3]==0 || w[2]==w[3] || w[4]==0 || w[5]>=6 || w[6]==0 || w[7]==0 || w[8]==0 || w[9]==0 {return Err(-22);}
        match w[10] {
            0 if w[11]==w[2] && w[12]!=0 && w[13]<=1 && w[7]==w[3]=>{},
            1 if w[11]<48 && w[12]!=0 && w[13]==0=>{},
            _=>return Err(-22),
        }
        if w[15]==0 || w[16]>4 || w[17]>7 || w[18]>1 || w[19]>1 || w[20]>2 || w[21]>1 || w[22]>4 || w[23]>3 {return Err(-22);}
        let finished=w[23]&2!=0;let ever=w[18]!=0;let fenced=w[19]!=0;
        if !finished && (w[23]&1!=0 || w[28..].iter().any(|word|*word!=0)) {return Err(-22);}
        if (w[16]==3)!=(w[17]!=0) {return Err(-22);}
        let coherent=match w[16] {
            0=>!finished && !ever && !fenced,
            1=>finished && !ever && !fenced,
            2=>finished && ever,
            3=>!ever && fenced,
            4=>fenced && w[20]==0 && (!ever || finished),
            _=>false,
        };
        if !coherent{return Err(-22);}Ok(Self(w))
    }
    /// The words are refused only because a Preparing/Ready row is fenced.
    /// Returns that row's reference, which the caller must match to the row it
    /// asked for: the fence-cleared copy is decoded only to read it.
    pub fn pre_commit_fenced(w:[u64;32])->Option<Reservation> {
        let mut cleared=w;cleared[19]=0;
        if !(w[16]<=1 && w[19]==1 && Self::from_words(w).is_err()){return None;}
        Self::from_words(cleared).ok().map(Self::reference)
    }
    pub fn from_bytes(bytes:&[u8])->Result<Self,i64> {
        if bytes.len()!=256{return Err(-22);}let mut words=[0;32];
        for (word,chunk) in words.iter_mut().zip(bytes.chunks_exact(8)){*word=u64::from_le_bytes(chunk.try_into().unwrap());}
        Self::from_words(words)
    }
    pub fn to_bytes(self)->[u8;256] {
        let mut bytes=[0u8;256];
        for (word,chunk) in self.0.iter().zip(bytes.chunks_exact_mut(8)){chunk.copy_from_slice(&word.to_le_bytes());}
        bytes
    }
    pub fn words(self)->[u64;32]{self.0}
    pub fn reference(self)->Reservation{Reservation([self.0[0],self.0[1]])}
    pub fn target(self)->Target{Target([self.0[2],self.0[3],self.0[4],self.0[5],self.0[6],self.0[7]])}
    pub fn phase(self)->u8{self.0[16] as u8}
    pub fn deadline(self)->u64{self.0[15]}
    pub fn physical_objects(self)->u64{self.0[20]}
    pub fn process_settled(self)->bool{self.0[21]!=0}
    pub fn prepare_digest(self)->[u8;32]{core::array::from_fn(|i|self.0[24+i/8].to_le_bytes()[i%8])}
    pub fn finish_digest(self)->Option<[u8;32]>{(self.0[23]&2!=0).then(||core::array::from_fn(|i|self.0[28+i/8].to_le_bytes()[i%8]))}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kernel_status_v1_round_trip_preserves_the_shared_golden_record() {
        let bytes:std::vec::Vec<u8>=include_str!("../../tests/fixtures/fsd-status-v1.hex")
            .split_whitespace().map(|s|u8::from_str_radix(s,16).unwrap()).collect();
        let status=LeaseStatus::from_bytes(&bytes).unwrap();
        assert_eq!(status.to_bytes().as_slice(),bytes.as_slice());
        assert_eq!(LeaseStatus::from_words(status.words()),Ok(status));
    }
    #[test]
    fn a_fenced_pre_commit_row_is_recognized_and_never_decoded(){
        let bytes:std::vec::Vec<u8>=include_str!("../../tests/fixtures/fsd-status-v1.hex")
            .split_whitespace().map(|s|u8::from_str_radix(s,16).unwrap()).collect();
        let mut w=LeaseStatus::from_bytes(&bytes).unwrap().words();
        // A finished Ready row, then the same row fenced.
        w[16]=1;w[17]=0;w[18]=0;w[19]=0;w[23]|=2;
        assert!(LeaseStatus::from_words(w).is_ok() && LeaseStatus::pre_commit_fenced(w).is_none());
        w[19]=1;
        assert_eq!(LeaseStatus::from_words(w),Err(-22));assert_eq!(LeaseStatus::pre_commit_fenced(w),Some(Reservation([w[0],w[1]])));
        // Preparing and fenced too; other incoherence is not this violation.
        let mut preparing=w;preparing[16]=0;preparing[23]=0;preparing[28..].fill(0);assert!(LeaseStatus::pre_commit_fenced(preparing).is_some());
        let mut malformed=w;malformed[2]=0;assert!(LeaseStatus::pre_commit_fenced(malformed).is_none());
        let mut committed=w;committed[16]=2;committed[18]=1;assert!(LeaseStatus::pre_commit_fenced(committed).is_none());
    }
}
