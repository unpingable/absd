#include <absd/runtime.h>
#include <assert.h>
#include <stddef.h>
extern uint64_t fixture_failed(void);
extern void fixture_wait(int64_t);
extern void fixture_query(int64_t);
extern void fixture_layout(uint64_t (*)[12]);
int main(void) {
 uint64_t rust[12];fixture_layout(&rust);
 const uint64_t c[12]={sizeof(struct absd_raw_spawn),_Alignof(struct absd_raw_spawn),
 offsetof(struct absd_raw_spawn,path),offsetof(struct absd_raw_spawn,path_length),
 offsetof(struct absd_raw_spawn,args),offsetof(struct absd_raw_spawn,argc),
 offsetof(struct absd_raw_spawn,env),offsetof(struct absd_raw_spawn,envc),
 offsetof(struct absd_raw_spawn,cwd),offsetof(struct absd_raw_spawn,cwd_length),
 offsetof(struct absd_raw_spawn,stdio),offsetof(struct absd_raw_spawn,handles)};
 for(size_t i=0;i<12;i++)assert(c[i]==rust[i]);
 assert(__absd_std_process_account_mode()==1);
 assert(__absd_std_process_construction_begin()==0);
 assert(__absd_std_process_construction_begin()==-11);
 assert(fixture_failed()==1);
 assert(__absd_std_process_construction_finish()==0);
 uint64_t failed[2];assert(__absd_std_process_failed_start(&failed)==1);
 assert(failed[0]==((UINT64_C(1)<<63)|71));assert((int64_t)failed[1]==-110);
 assert(__absd_std_process_construction_begin()==-11);
 assert(__absd_std_process_failed_start_end(failed[0]+1)==-116);
 uint64_t stale_record[4];assert(__absd_std_process_failed_start_reap(failed[0]+1,&stale_record)==-116);
 fixture_query(-38);assert(__absd_std_process_failed_start_end(failed[0])==-38);
 fixture_query(INT64_C(0x4b494c4c0001));assert(__absd_std_process_failed_start_end(failed[0])==0);
 uint64_t record[4];fixture_wait(0);assert(__absd_std_process_failed_start_reap(failed[0],&record)==0);
 fixture_wait(-14);assert(__absd_std_process_failed_start_reap(failed[0],&record)==-14);
 assert(__absd_std_process_failed_start(&failed)==1);
 fixture_wait(1);assert(__absd_std_process_failed_start_reap(failed[0],&record)==1);
 assert(record[0]==1 && record[1]==7);
 assert(__absd_std_process_failed_start(&failed)==0 && failed[0]==0 && failed[1]==0);
 assert(__absd_std_process_construction_begin()==0);
 assert(__absd_std_process_construction_finish()==0);
 return 0;
}
