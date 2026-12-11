/* A library whose internal function is named only in .gnu_debugdata
 * (MiniDebugInfo), as Android system libraries are: see run_unit.sh */
__attribute__((noinline)) static int mdi_hidden(int x)
{
	return x * 7 + 3;
}

/* exported: where mdi_hidden is, and a use of it so it stays */
void *mdi_addr(void)
{
	volatile int r = mdi_hidden(1);
	(void)r;
	return (void *)mdi_hidden;
}
