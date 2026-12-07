--  Test-only budget substitution. The sampler, SHAKE and signing code are
--  the production sources. For all-zero seed/nonce, Python hashlib SHAKE
--  gives five uniform blocks, two eta blocks, and at most 2/3/2 draws per
--  challenge index for ML-DSA-44/65/87 respectively.
private package ML_DSA.Limits with Pure, SPARK_Mode is
#if Mode = "last" or Mode = "short" then
#if Mode = "last" then
   Trim : constant := 0;
#else
   Trim : constant := 1;
#end if;
   Uniform_Blocks : constant := 5 - Trim;
   Eta_Blocks : constant := 2 - Trim;
   Challenge_Draws : constant := (if ML_DSA_K = 6 then 3 else 2) - Trim;
#else
#if Mode = "matrix" then
   Uniform_Blocks : constant := 0;
#else
   Uniform_Blocks : constant := 256;
#end if;
#if Mode = "eta" then
   Eta_Blocks : constant := 0;
#else
   Eta_Blocks : constant := 256;
#end if;
#if Mode = "challenge" then
   Challenge_Draws : constant := 0;
#else
   Challenge_Draws : constant := 65_536;
#end if;
#end if;
#if Mode = "sign" then
   Sign_Attempts : constant := 0;
#else
   Sign_Attempts : constant := 1_000;
#end if;
end ML_DSA.Limits;
