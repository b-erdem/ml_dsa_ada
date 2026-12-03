--  FIPS 204 Appendix C permits larger bounds than the minima in Table 3.
--  The test project substitutes this private unit to exercise the boundaries.
private package ML_DSA.Limits with Pure, SPARK_Mode is
   Uniform_Blocks  : constant := 256;
   Eta_Blocks      : constant := 256;
   Challenge_Draws : constant := 65_536;  --  per coefficient
   Sign_Attempts   : constant := 1_000;
end ML_DSA.Limits;
