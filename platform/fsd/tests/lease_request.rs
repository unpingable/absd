use absd_fsd::{lease_request::{Policy,ReserveRequest},proto::{self,Mount,derive,status}};
fn request(policy:Policy)->ReserveRequest{ReserveRequest{constructor:11,token:13,serial:17,policy,cwd:Some(b"/home/operator".to_vec())}}
fn body(frame:&[u8])->&[u8]{assert!(proto::verify(frame));&frame[proto::HEADER..frame.len()-proto::TRAILER]}
#[test]fn exact_versioned_request_and_digest_match_shared_body_vector(){
 let request=request(Policy::ReadOnly);let frame=request.frame().unwrap();
 let bytes:Vec<u8>=include_str!("../../tests/fixtures/fsd-lease-request-v1.hex").split_whitespace().map(|s|u8::from_str_radix(s,16).unwrap()).collect();
 assert_eq!(body(&frame),bytes);let(decoded,digest)=ReserveRequest::decode(body(&frame)).unwrap();assert_eq!(decoded,request);
 assert_eq!(digest,ReserveRequest::decode(&bytes).unwrap().1);
 assert_eq!(digest,[66,35,75,178,88,7,237,122,2,201,251,214,43,159,122,180,57,109,0,132,188,238,160,179,91,34,182,175,84,115,52,149]);
}
#[test]fn root_child_and_all_narrowing_variants_round_trip(){
 for policy in [Policy::Same,Policy::ReadOnly,Policy::Mounts(vec![Mount::new(b"/bin",false)]),Policy::Root(vec![Mount::new(b"/home/operator",true)])]{
  for cwd in [None,Some(b"/".to_vec())]{let request=ReserveRequest{cwd,..request(policy.clone())};let frame=request.frame().unwrap();assert_eq!(ReserveRequest::decode(body(&frame)).unwrap().0,request);}
 }
}
#[test]fn truncated_trailing_and_unknown_version_bodies_refuse(){
 let frame=request(Policy::ReadOnly).frame().unwrap();let bytes=body(&frame);
 for n in 0..bytes.len(){assert!(ReserveRequest::decode(&bytes[..n]).is_err(),"prefix {n}");}
 let mut changed=bytes.to_vec();changed.push(0);assert!(ReserveRequest::decode(&changed).is_err());
 let mut changed=bytes.to_vec();changed[1]=2;assert_eq!(ReserveRequest::decode(&changed),Err(status::UNSUPPORTED));
}
#[test]fn metadata_has_no_zero_identity_and_root_cannot_select_child_policy(){
 for request in [ReserveRequest{constructor:0,..request(Policy::Same)},ReserveRequest{token:0,..request(Policy::Same)},ReserveRequest{serial:0,..request(Policy::Same)}]{assert!(request.frame().is_err());}
 let frame=request(Policy::Root(vec![])).frame().unwrap();let mut bytes=body(&frame).to_vec();bytes[26]=derive::SAME;assert!(ReserveRequest::decode(&bytes).is_err());
}
#[test]fn path_bounds_normalization_and_duplicate_mounts_are_checked_before_encoding(){
 for cwd in [vec![],b"relative".to_vec(),b"/a/../b".to_vec(),vec![b'/';proto::MAX_PATH+1]]{assert!(ReserveRequest{cwd:Some(cwd),..request(Policy::Same)}.frame().is_err());}
 for mounts in [vec![Mount::new(b"/bin",false),Mount::new(b"/bin",true)],vec![Mount::new(b"/",false)],vec![Mount::new(b"relative",false)],vec![Mount::new(b"/bin",false);proto::MAX_MOUNTS+1]]{assert!(request(Policy::Mounts(mounts)).frame().is_err());}
}
