with Ada.Command_Line;
with Ada.Streams.Stream_IO;
with Ada.Text_IO;
with ML_DSA.Sampling;
with ML_DSA.Sign;

procedure Check_Boundary is
   use ML_DSA;
   use type U8;
   use type I32;
   package IO renames Ada.Streams.Stream_IO;
   Mode : constant String := Ada.Command_Line.Argument (1);
   Fixture : constant String := Ada.Command_Line.Argument (2);
   File : IO.File_Type;
   Seed : constant Byte_Array_32 := [others => 0];
   Rho_Prime : constant Byte_Array_64 := [others => 0];
   Challenge : constant Byte_Array (0 .. C_Tilde_Bytes - 1) := [others => 0];
   Empty : constant Byte_Array (1 .. 0) := [others => 0];
   PK : Byte_Array (0 .. PK_Bytes - 1);
   SK : Byte_Array (0 .. SK_Bytes - 1);
   Sig : Byte_Array (0 .. Sig_Bytes - 1);
   R : Polynomial;
   Ok : Boolean;

   procedure Check_Poly is
      Expected : Polynomial;
   begin
      pragma Assert (Ok = (Mode = "last"));
      if Ok then
         Polynomial'Read (IO.Stream (File), Expected);
         pragma Assert (R = Expected);
      else
         pragma Assert (for all V of R => V = 0);
      end if;
   end Check_Poly;
begin
   if Mode = "last" or Mode = "short" then
      if Mode = "last" then
         IO.Open (File, IO.In_File, Fixture & ".polys");
      end if;
      Sampling.Poly_Uniform (R, Seed, 0, Ok);
      Check_Poly;
      Sampling.Poly_Uniform_Eta (R, Rho_Prime, 0, Ok);
      Check_Poly;
      Sampling.Poly_Challenge (R, Challenge, Ok);
      Check_Poly;
      if Mode = "last" then
         IO.Close (File);
      else
         begin
            Sampling.Poly_Uniform (R, Seed, 0);
            raise Program_Error with "uniform sampler returned after exhaustion";
         exception
            when Sampling_Error => null;
         end;
         begin
            Sampling.Poly_Uniform_Eta (R, Rho_Prime, 0);
            raise Program_Error with "eta sampler returned after exhaustion";
         exception
            when Sampling_Error => null;
         end;
         begin
            Sampling.Poly_Challenge (R, Challenge);
            raise Program_Error with "challenge sampler returned after exhaustion";
         exception
            when Sampling_Error => null;
         end;
      end if;
   elsif Mode = "normal" then
      IO.Create (File, IO.Out_File, Fixture & ".polys");
      Sampling.Poly_Uniform (R, Seed, 0);
      Polynomial'Write (IO.Stream (File), R);
      Sampling.Poly_Uniform_Eta (R, Rho_Prime, 0);
      Polynomial'Write (IO.Stream (File), R);
      Sampling.Poly_Challenge (R, Challenge);
      Polynomial'Write (IO.Stream (File), R);
      IO.Close (File);
      Sign.KeyGen (PK, SK, Seed, Ok);
      pragma Assert (Ok);
      Sign.Sign (Sig, Ok, Empty, Empty, Seed, SK);
      pragma Assert (Ok and then Sign.Verify (Sig, Empty, Empty, PK));
      IO.Create (File, IO.Out_File, Fixture);
      Byte_Array'Write (IO.Stream (File), PK);
      Byte_Array'Write (IO.Stream (File), SK);
      Byte_Array'Write (IO.Stream (File), Sig);
      IO.Close (File);
   else
      IO.Open (File, IO.In_File, Fixture);
      Byte_Array'Read (IO.Stream (File), PK);
      Byte_Array'Read (IO.Stream (File), SK);
      Byte_Array'Read (IO.Stream (File), Sig);
      IO.Close (File);
      pragma Assert (Sign.Verify (Sig, Empty, Empty, PK) = (Mode = "eta" or Mode = "sign"));
      Sign.Sign (Sig, Ok, Empty, Empty, Seed, SK);
      pragma Assert (Ok = (Mode = "eta"));
      if not Ok then
         pragma Assert (for all B of Sig => B = 0);
      end if;
      Sign.Sign_With_Self_Verify (Sig, Ok, Empty, Empty, Seed, SK, PK);
      pragma Assert (Ok = (Mode = "eta"));
      if not Ok then
         pragma Assert (for all B of Sig => B = 0);
      end if;
      Sign.KeyGen (PK, SK, Seed, Ok);
      pragma Assert (Ok = (Mode = "challenge" or Mode = "sign"));
      if not Ok then
         pragma Assert ((for all B of PK => B = 0) and (for all B of SK => B = 0));
         begin
            Sign.KeyGen (PK, SK, Seed);
            raise Program_Error with "missing Sampling_Error";
         exception
            when Sampling_Error => null;
         end;
      end if;
   end if;
   Ada.Text_IO.Put_Line ("ML-DSA boundary check passed: " & Mode);
end Check_Boundary;
