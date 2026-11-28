use absd_fsd::lease_service::{Kernel, Registry};
use absd_fsd::lease_status::{LeaseStatus,Reservation};

// Compile-time consumer check: production management must use the same
// kernel boundary that the actual service wrapper will implement.
fn registry_is_bounded<K:Kernel>(registry:&Registry<K>){assert_eq!(registry.capacity(),48);}
#[test]
fn fixed_registry_has_no_transport_pool(){
    struct Unused;
    impl Kernel for Unused {
        fn prepare(&mut self,_:u64,_:u64,_:Option<Reservation>,_:u64,_:&[u8;32])->Result<(Reservation,bool),i64>{panic!("no allocation")}
        fn status(&mut self,_:u64)->Result<Option<LeaseStatus>,i64>{panic!("no observation")}
        fn pipe(&mut self,_:Reservation)->Result<[u64;2],i64>{panic!("no pipe")}
        fn finish(&mut self,_:Reservation,_:u64,_:u64,_:[u64;4])->Result<(),i64>{panic!("no finish")}
        fn cancel(&mut self,_:Reservation)->Result<(),i64>{panic!("no cancel")}
        fn fence(&mut self,_:Reservation)->Result<(),i64>{panic!("no fence")}
        fn retire(&mut self,_:Reservation,_:bool)->Result<(),i64>{panic!("no retire")}
        fn close(&mut self,_:u64)->Result<(),i64>{panic!("no close")}
    }
    let registry=Registry::new(Unused);registry_is_bounded(&registry);
    for row in 0..48{assert_eq!(registry.endpoints(row),None);}
}
