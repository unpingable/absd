/* Reads the scripted kernel (SPAWN_RT, tests/fixtures/spawn_runtime.rs.in)
   before main, so a consumer that clears its environment (env -i) still
   runs against the script it was started with. */
void spawn_rt_init(void);

__attribute__((constructor)) static void start(void)
{
    spawn_rt_init();
}
