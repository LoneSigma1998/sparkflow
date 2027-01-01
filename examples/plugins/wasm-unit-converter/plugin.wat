;; Sparkflow isolated WASM starter plugin: Unit Converter (`starter.wasm-unit-converter`)
;;
;; Guest ABI (matches crates/wasm-runtime/src/engine.rs & apps/sparkflow-wasm-host):
;;   - (memory (export "memory") 1)              : 64 KiB linear memory (zero dynamic growth)
;;   - (func (export "alloc") (param i32) (result i32))
;;   - (func (export "query") (param i32 i32) (result i64))
;;       Input : JSON-encoded sparkflow_plugin_sdk::QueryRequest
;;       Output: packed ((out_ptr as i64) << 32) | (out_len as i64)
;;               pointing to JSON-encoded Vec<sparkflow_plugin_sdk::QueryItem>
;;   - (func (export "execute") (param i32 i32) (result i64))
;;       Output: packed pointer/length to JSON-encoded Vec<ExecutionEvent>
;;
;; Linear memory layout (1 page = 65,536 bytes):
;;   0x0000..0x0FFF : Static read-only constants, unit labels, help & execute JSON
;;   0x1000..0x3FFF : Host-written request buffer returned by `alloc` (12 KiB)
;;   0x4000..0xEFFF : Dynamically emitted QueryItem JSON response buffer (44 KiB)
;;   0xF000..0xF03F : Scratch buffer for decimal integer formatting
;;   0xF040..0xF07F : Scratch buffer for lowercased unit token

(module
  (memory (export "memory") 1 1)

  ;; Mutable output cursor and emitted item counter (reset per invocation)
  (global $out_pos (mut i32) (i32.const 0x4000))
  (global $item_count (mut i32) (i32.const 0))

  ;; Static JSON fragments & needle
  (data (i32.const 0x0000) "\"text\":\"")                                    ;; len 8
  (data (i32.const 0x0010) "{\"id\":\"starter.wasm-unit-converter:")         ;; len 35
  (data (i32.const 0x0040) "\",\"title\":\"")                                ;; len 11
  (data (i32.const 0x0050) "\",\"subtitle\":\"")                             ;; len 14
  (data (i32.const 0x0060) " (WASM sandbox)\",\"score\":")                   ;; len 25
  (data (i32.const 0x0080) ".0,\"effect\":\"pure\"}")                        ;; len 19
  (data (i32.const 0x00A0) " = ")                                            ;; len 3

  ;; Unit labels
  (data (i32.const 0x00B0) "km")       ;; 0x00B0, len 2
  (data (i32.const 0x00B4) "mi")       ;; 0x00B4, len 2
  (data (i32.const 0x00B8) "m")        ;; 0x00B8, len 1
  (data (i32.const 0x00BC) "cm")       ;; 0x00BC, len 2
  (data (i32.const 0x00C0) "mm")       ;; 0x00C0, len 2
  (data (i32.const 0x00C4) "ft")       ;; 0x00C4, len 2
  (data (i32.const 0x00C8) "in")       ;; 0x00C8, len 2
  (data (i32.const 0x00CC) "C")        ;; 0x00CC, len 1
  (data (i32.const 0x00D0) "F")        ;; 0x00D0, len 1
  (data (i32.const 0x00D4) "K")        ;; 0x00D4, len 1
  (data (i32.const 0x00D8) "kg")       ;; 0x00D8, len 2
  (data (i32.const 0x00DC) "lb")       ;; 0x00DC, len 2
  (data (i32.const 0x00E0) "g")        ;; 0x00E0, len 1
  (data (i32.const 0x00E4) "oz")       ;; 0x00E4, len 2
  (data (i32.const 0x00E8) "B")        ;; 0x00E8, len 1
  (data (i32.const 0x00EC) "KB")       ;; 0x00EC, len 2
  (data (i32.const 0x00F0) "MB")       ;; 0x00F0, len 2
  (data (i32.const 0x00F4) "GB")       ;; 0x00F4, len 2
  (data (i32.const 0x00F8) "TB")       ;; 0x00F8, len 2
  (data (i32.const 0x00FC) "overflow") ;; 0x00FC, len 8

  ;; Default help QueryItem array for empty or unrecognized queries (len 750)
  (data (i32.const 0x0200)
    "[{\"id\":\"starter.wasm-unit-converter:help-len\",\"title\":\"Length: 100 km | 10 mi | 6 ft | 12 in | 180 cm\",\"subtitle\":\"Type: unit <number> <unit> (isolated WASM sandbox)\",\"score\":100.0,\"effect\":\"pure\"},{\"id\":\"starter.wasm-unit-converter:help-temp\",\"title\":\"Temperature: 37 c | 98.6 f | 300 k\",\"subtitle\":\"Celsius / Fahrenheit / Kelvin offline conversion\",\"score\":95.0,\"effect\":\"pure\"},{\"id\":\"starter.wasm-unit-converter:help-mass\",\"title\":\"Mass: 70 kg | 150 lb | 500 g | 16 oz\",\"subtitle\":\"Kilograms / Pounds / Grams / Ounces offline conversion\",\"score\":90.0,\"effect\":\"pure\"},{\"id\":\"starter.wasm-unit-converter:help-data\",\"title\":\"Data: 2.5 gb | 512 mb | 4096 kb | 1 tb\",\"subtitle\":\"Binary IEC 1024-step storage conversion\",\"score\":85.0,\"effect\":\"pure\"}]"
  )

  ;; ExecutionEvent array for `execute` export (len 124)
  (data (i32.const 0x0600)
    "[{\"started\":\"starter.wasm-unit-converter\"},{\"output\":\"Pure WASM unit converter executed inside sandbox\"},{\"completed\":true}]"
  )

  ;; Pack (ptr, len) into Sparkflow's i64 return convention: (ptr << 32) | len
  (func $pack (param $ptr i32) (param $len i32) (result i64)
    (i64.or
      (i64.shl (i64.extend_i32_u (local.get $ptr)) (i64.const 32))
      (i64.extend_i32_u (local.get $len))
    )
  )

  ;; Append a single byte into output buffer with hard bounds guard (< 0xEFF0)
  (func $write_byte (param $b i32)
    (local $pos i32)
    (local.set $pos (global.get $out_pos))
    (if (i32.lt_u (local.get $pos) (i32.const 0xEFF0))
      (then
        (i32.store8 (local.get $pos) (local.get $b))
        (global.set $out_pos (i32.add (local.get $pos) (i32.const 1)))
      )
    )
  )

  ;; Append a static byte slice into output buffer
  (func $write_bytes (param $src i32) (param $len i32)
    (local $i i32)
    (block $done
      (loop $loop
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (call $write_byte (i32.load8_u (i32.add (local.get $src) (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $loop)
      )
    )
  )

  ;; Write an unsigned 64-bit integer in base 10
  (func $write_u64 (param $n i64)
    (local $len i32)
    (local $rem i64)
    (if (i64.eqz (local.get $n))
      (then
        (call $write_byte (i32.const 48)) ;; '0'
        (return)
      )
    )
    (block $done_div
      (loop $div_loop
        (br_if $done_div (i64.eqz (local.get $n)))
        (local.set $rem (i64.rem_u (local.get $n) (i64.const 10)))
        (i32.store8
          (i32.add (i32.const 0xF000) (local.get $len))
          (i32.add (i32.wrap_i64 (local.get $rem)) (i32.const 48))
        )
        (local.set $len (i32.add (local.get $len) (i32.const 1)))
        (local.set $n (i64.div_u (local.get $n) (i64.const 10)))
        (br $div_loop)
      )
    )
    (block $done_emit
      (loop $emit_loop
        (br_if $done_emit (i32.eqz (local.get $len)))
        (local.set $len (i32.sub (local.get $len) (i32.const 1)))
        (call $write_byte (i32.load8_u (i32.add (i32.const 0xF000) (local.get $len))))
        (br $emit_loop)
      )
    )
  )

  ;; Write an f64 rounded to 3 decimal places, trimming trailing fractional zeros.
  (func $write_f64 (param $x f64)
    (local $abs_x f64)
    (local $scaled i64)
    (local $whole i64)
    (local $frac i32)
    (local $d1 i32)
    (local $d2 i32)
    (local $d3 i32)

    ;; Guard NaN / Inf / magnitudes >= 1e12 so truncation can never trap
    (local.set $abs_x (f64.abs (local.get $x)))
    (if (i32.eqz (f64.lt (local.get $abs_x) (f64.const 1000000000000.0)))
      (then
        (call $write_bytes (i32.const 0x00FC) (i32.const 8)) ;; "overflow"
        (return)
      )
    )

    ;; Scale by 1000 and round to nearest integer
    (local.set $scaled
      (i64.trunc_f64_u (f64.nearest (f64.mul (local.get $abs_x) (f64.const 1000.0))))
    )

    ;; Emit '-' only when negative and non-zero after rounding
    (if (i32.and (f64.lt (local.get $x) (f64.const 0.0)) (i64.ne (local.get $scaled) (i64.const 0)))
      (then
        (call $write_byte (i32.const 45)) ;; '-'
      )
    )

    (local.set $whole (i64.div_u (local.get $scaled) (i64.const 1000)))
    (local.set $frac (i32.wrap_i64 (i64.rem_u (local.get $scaled) (i64.const 1000))))
    (call $write_u64 (local.get $whole))

    (if (i32.ne (local.get $frac) (i32.const 0))
      (then
        (call $write_byte (i32.const 46)) ;; '.'
        (local.set $d1 (i32.div_u (local.get $frac) (i32.const 100)))
        (local.set $d2 (i32.rem_u (i32.div_u (local.get $frac) (i32.const 10)) (i32.const 10)))
        (local.set $d3 (i32.rem_u (local.get $frac) (i32.const 10)))
        (call $write_byte (i32.add (local.get $d1) (i32.const 48)))
        (if (i32.or (i32.ne (local.get $d2) (i32.const 0)) (i32.ne (local.get $d3) (i32.const 0)))
          (then
            (call $write_byte (i32.add (local.get $d2) (i32.const 48)))
            (if (i32.ne (local.get $d3) (i32.const 0))
              (then
                (call $write_byte (i32.add (local.get $d3) (i32.const 48)))
              )
            )
          )
        )
      )
    )
  )

  ;; Emit one QueryItem JSON object into the output array
  (func $emit_item
    (param $val_out f64)
    (param $out_u_ptr i32)
    (param $out_u_len i32)
    (param $val_in f64)
    (param $in_u_ptr i32)
    (param $in_u_len i32)
    (param $score i32)

    (local $idx i32)
    (local.set $idx (global.get $item_count))
    (if (i32.gt_u (local.get $idx) (i32.const 0))
      (then (call $write_byte (i32.const 44))) ;; ','
    )
    (global.set $item_count (i32.add (local.get $idx) (i32.const 1)))

    ;; {"id":"starter.wasm-unit-converter:<idx>","title":"<val_out> <out_u>","subtitle":"<val_in> <in_u> = <val_out> <out_u> (WASM sandbox)","score":<score>.0,"effect":"pure"}
    (call $write_bytes (i32.const 0x0010) (i32.const 35))
    (call $write_u64 (i64.extend_i32_u (local.get $idx)))
    (call $write_bytes (i32.const 0x0040) (i32.const 11))
    (call $write_f64 (local.get $val_out))
    (call $write_byte (i32.const 32))
    (call $write_bytes (local.get $out_u_ptr) (local.get $out_u_len))
    (call $write_bytes (i32.const 0x0050) (i32.const 14))
    (call $write_f64 (local.get $val_in))
    (call $write_byte (i32.const 32))
    (call $write_bytes (local.get $in_u_ptr) (local.get $in_u_len))
    (call $write_bytes (i32.const 0x00A0) (i32.const 3))
    (call $write_f64 (local.get $val_out))
    (call $write_byte (i32.const 32))
    (call $write_bytes (local.get $out_u_ptr) (local.get $out_u_len))
    (call $write_bytes (i32.const 0x0060) (i32.const 25))
    (call $write_u64 (i64.extend_i32_u (local.get $score)))
    (call $write_bytes (i32.const 0x0080) (i32.const 19))
  )

  ;; Locate the value byte offset right after `"text":"` inside [ptr, end), or return -1
  (func $find_text_field (param $ptr i32) (param $end i32) (result i32)
    (local $i i32)
    (local $j i32)
    (local $limit i32)
    (if (i32.lt_u (i32.sub (local.get $end) (local.get $ptr)) (i32.const 8))
      (then (return (i32.const -1)))
    )
    (local.set $limit (i32.sub (local.get $end) (i32.const 8)))
    (local.set $i (local.get $ptr))
    (block $not_found
      (loop $outer
        (br_if $not_found (i32.gt_u (local.get $i) (local.get $limit)))
        (local.set $j (i32.const 0))
        (block $mismatch
          (loop $inner
            (if (i32.eq (local.get $j) (i32.const 8))
              (then (return (i32.add (local.get $i) (i32.const 8))))
            )
            (br_if $mismatch
              (i32.ne
                (i32.load8_u (i32.add (local.get $i) (local.get $j)))
                (i32.load8_u (local.get $j))
              )
            )
            (local.set $j (i32.add (local.get $j) (i32.const 1)))
            (br $inner)
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $outer)
      )
    )
    (i32.const -1)
  )

  ;; Allocate request buffer inside linear memory (0x1000..0x3FFF)
  (func (export "alloc") (param $size i32) (result i32)
    (i32.const 0x1000)
  )

  ;; Execute QueryRequest JSON and return packed QueryItem[] JSON
  (func (export "query") (param $ptr i32) (param $len i32) (result i64)
    (local $end i32)
    (local $p i32)
    (local $q_end i32)
    (local $ch i32)
    (local $neg i32)
    (local $has_digits i32)
    (local $val f64)
    (local $scale f64)
    (local $ulen i32)
    (local $ucode i32)
    (local $out_len i32)

    ;; Bound request slice within 12 KiB input window
    (if (i32.gt_u (local.get $len) (i32.const 12288))
      (then (local.set $len (i32.const 12288)))
    )
    (local.set $end (i32.add (local.get $ptr) (local.get $len)))

    ;; Find `"text":"` in QueryRequest JSON
    (local.set $p (call $find_text_field (local.get $ptr) (local.get $end)))
    (if (i32.lt_s (local.get $p) (i32.const 0))
      (then (return (call $pack (i32.const 0x0200) (i32.const 750))))
    )

    ;; Locate closing unescaped quote of text field
    (local.set $q_end (local.get $p))
    (block $found_quote
      (loop $scan_quote
        (br_if $found_quote (i32.ge_u (local.get $q_end) (local.get $end)))
        (local.set $ch (i32.load8_u (local.get $q_end)))
        (if (i32.eq (local.get $ch) (i32.const 92)) ;; '\'
          (then
            (local.set $q_end (i32.add (local.get $q_end) (i32.const 2)))
            (br $scan_quote)
          )
        )
        (br_if $found_quote (i32.eq (local.get $ch) (i32.const 34))) ;; '"'
        (local.set $q_end (i32.add (local.get $q_end) (i32.const 1)))
        (br $scan_quote)
      )
    )

    ;; Skip leading spaces/tabs
    (block $ws1_done
      (loop $ws1
        (br_if $ws1_done (i32.ge_u (local.get $p) (local.get $q_end)))
        (local.set $ch (i32.load8_u (local.get $p)))
        (br_if $ws1_done (i32.and (i32.ne (local.get $ch) (i32.const 32)) (i32.ne (local.get $ch) (i32.const 9))))
        (local.set $p (i32.add (local.get $p) (i32.const 1)))
        (br $ws1)
      )
    )

    ;; Optional leading "unit " prefix (case-insensitive)
    (if (i32.ge_u (i32.sub (local.get $q_end) (local.get $p)) (i32.const 5))
      (then
        (if
          (i32.and
            (i32.and
              (i32.eq (i32.or (i32.load8_u (local.get $p)) (i32.const 32)) (i32.const 117)) ;; 'u'
              (i32.eq (i32.or (i32.load8_u (i32.add (local.get $p) (i32.const 1))) (i32.const 32)) (i32.const 110)) ;; 'n'
            )
            (i32.and
              (i32.and
                (i32.eq (i32.or (i32.load8_u (i32.add (local.get $p) (i32.const 2))) (i32.const 32)) (i32.const 105)) ;; 'i'
                (i32.eq (i32.or (i32.load8_u (i32.add (local.get $p) (i32.const 3))) (i32.const 32)) (i32.const 116)) ;; 't'
              )
              (i32.eq (i32.load8_u (i32.add (local.get $p) (i32.const 4))) (i32.const 32)) ;; ' '
            )
          )
          (then
            (local.set $p (i32.add (local.get $p) (i32.const 5)))
            (block $ws1b_done
              (loop $ws1b
                (br_if $ws1b_done (i32.ge_u (local.get $p) (local.get $q_end)))
                (br_if $ws1b_done (i32.ne (i32.load8_u (local.get $p)) (i32.const 32)))
                (local.set $p (i32.add (local.get $p) (i32.const 1)))
                (br $ws1b)
              )
            )
          )
        )
      )
    )

    ;; Optional sign
    (if (i32.lt_u (local.get $p) (local.get $q_end))
      (then
        (local.set $ch (i32.load8_u (local.get $p)))
        (if (i32.eq (local.get $ch) (i32.const 45)) ;; '-'
          (then
            (local.set $neg (i32.const 1))
            (local.set $p (i32.add (local.get $p) (i32.const 1)))
          )
          (else
            (if (i32.eq (local.get $ch) (i32.const 43)) ;; '+'
              (then (local.set $p (i32.add (local.get $p) (i32.const 1))))
            )
          )
        )
      )
    )

    ;; Parse integer part
    (local.set $val (f64.const 0.0))
    (block $int_done
      (loop $int_loop
        (br_if $int_done (i32.ge_u (local.get $p) (local.get $q_end)))
        (local.set $ch (i32.load8_u (local.get $p)))
        (br_if $int_done (i32.or (i32.lt_u (local.get $ch) (i32.const 48)) (i32.gt_u (local.get $ch) (i32.const 57))))
        (local.set $has_digits (i32.const 1))
        (local.set $val
          (f64.add
            (f64.mul (local.get $val) (f64.const 10.0))
            (f64.convert_i32_u (i32.sub (local.get $ch) (i32.const 48)))
          )
        )
        (local.set $p (i32.add (local.get $p) (i32.const 1)))
        (br $int_loop)
      )
    )

    ;; Optional fractional part
    (if (i32.lt_u (local.get $p) (local.get $q_end))
      (then
        (if (i32.eq (i32.load8_u (local.get $p)) (i32.const 46)) ;; '.'
          (then
            (local.set $p (i32.add (local.get $p) (i32.const 1)))
            (local.set $scale (f64.const 0.1))
            (block $frac_done
              (loop $frac_loop
                (br_if $frac_done (i32.ge_u (local.get $p) (local.get $q_end)))
                (local.set $ch (i32.load8_u (local.get $p)))
                (br_if $frac_done (i32.or (i32.lt_u (local.get $ch) (i32.const 48)) (i32.gt_u (local.get $ch) (i32.const 57))))
                (local.set $has_digits (i32.const 1))
                (local.set $val
                  (f64.add
                    (local.get $val)
                    (f64.mul (f64.convert_i32_u (i32.sub (local.get $ch) (i32.const 48))) (local.get $scale))
                  )
                )
                (local.set $scale (f64.mul (local.get $scale) (f64.const 0.1)))
                (local.set $p (i32.add (local.get $p) (i32.const 1)))
                (br $frac_loop)
              )
            )
          )
        )
      )
    )

    (if (i32.eqz (local.get $has_digits))
      (then (return (call $pack (i32.const 0x0200) (i32.const 750))))
    )
    (if (i32.ne (local.get $neg) (i32.const 0))
      (then (local.set $val (f64.neg (local.get $val))))
    )

    ;; Skip whitespace between number and unit
    (block $ws2_done
      (loop $ws2
        (br_if $ws2_done (i32.ge_u (local.get $p) (local.get $q_end)))
        (local.set $ch (i32.load8_u (local.get $p)))
        (br_if $ws2_done (i32.and (i32.ne (local.get $ch) (i32.const 32)) (i32.ne (local.get $ch) (i32.const 9))))
        (local.set $p (i32.add (local.get $p) (i32.const 1)))
        (br $ws2)
      )
    )

    ;; Pack up to 4 lowercased ASCII letters of unit token into $ucode
    (local.set $ulen (i32.const 0))
    (local.set $ucode (i32.const 0))
    (block $unit_done
      (loop $unit_loop
        (br_if $unit_done (i32.ge_u (local.get $p) (local.get $q_end)))
        (local.set $ch (i32.load8_u (local.get $p)))
        ;; Lowercase A-Z
        (if (i32.and (i32.ge_u (local.get $ch) (i32.const 65)) (i32.le_u (local.get $ch) (i32.const 90)))
          (then (local.set $ch (i32.or (local.get $ch) (i32.const 32))))
        )
        ;; Stop on non-letter
        (br_if $unit_done (i32.or (i32.lt_u (local.get $ch) (i32.const 97)) (i32.gt_u (local.get $ch) (i32.const 122))))
        (if (i32.ge_u (local.get $ulen) (i32.const 4))
          (then (return (call $pack (i32.const 0x0200) (i32.const 750))))
        )
        (local.set $ucode (i32.or (i32.shl (local.get $ucode) (i32.const 8)) (local.get $ch)))
        (local.set $ulen (i32.add (local.get $ulen) (i32.const 1)))
        (local.set $p (i32.add (local.get $p) (i32.const 1)))
        (br $unit_loop)
      )
    )

    (if (i32.eqz (local.get $ulen))
      (then (return (call $pack (i32.const 0x0200) (i32.const 750))))
    )

    ;; Begin JSON output array at 0x4000
    (global.set $out_pos (i32.const 0x4000))
    (global.set $item_count (i32.const 0))
    (call $write_byte (i32.const 91)) ;; '['

    ;; --- Length ---
    ;; km (0x6b6d)
    (if (i32.eq (local.get $ucode) (i32.const 0x6b6d))
      (then
        (call $emit_item (f64.mul (local.get $val) (f64.const 0.621371192237)) (i32.const 0x00B4) (i32.const 2) (local.get $val) (i32.const 0x00B0) (i32.const 2) (i32.const 100))
        (call $emit_item (f64.mul (local.get $val) (f64.const 1000.0)) (i32.const 0x00B8) (i32.const 1) (local.get $val) (i32.const 0x00B0) (i32.const 2) (i32.const 95))
        (call $emit_item (f64.mul (local.get $val) (f64.const 3280.83989501)) (i32.const 0x00C4) (i32.const 2) (local.get $val) (i32.const 0x00B0) (i32.const 2) (i32.const 90))
      )
    )
    ;; mi (0x6d69)
    (if (i32.eq (local.get $ucode) (i32.const 0x6d69))
      (then
        (call $emit_item (f64.mul (local.get $val) (f64.const 1.609344)) (i32.const 0x00B0) (i32.const 2) (local.get $val) (i32.const 0x00B4) (i32.const 2) (i32.const 100))
        (call $emit_item (f64.mul (local.get $val) (f64.const 1609.344)) (i32.const 0x00B8) (i32.const 1) (local.get $val) (i32.const 0x00B4) (i32.const 2) (i32.const 95))
        (call $emit_item (f64.mul (local.get $val) (f64.const 5280.0)) (i32.const 0x00C4) (i32.const 2) (local.get $val) (i32.const 0x00B4) (i32.const 2) (i32.const 90))
      )
    )
    ;; m (0x6d)
    (if (i32.eq (local.get $ucode) (i32.const 0x6d))
      (then
        (call $emit_item (f64.mul (local.get $val) (f64.const 3.28083989501)) (i32.const 0x00C4) (i32.const 2) (local.get $val) (i32.const 0x00B8) (i32.const 1) (i32.const 100))
        (call $emit_item (f64.mul (local.get $val) (f64.const 100.0)) (i32.const 0x00BC) (i32.const 2) (local.get $val) (i32.const 0x00B8) (i32.const 1) (i32.const 95))
        (call $emit_item (f64.mul (local.get $val) (f64.const 0.001)) (i32.const 0x00B0) (i32.const 2) (local.get $val) (i32.const 0x00B8) (i32.const 1) (i32.const 90))
      )
    )
    ;; cm (0x636d)
    (if (i32.eq (local.get $ucode) (i32.const 0x636d))
      (then
        (call $emit_item (f64.div (local.get $val) (f64.const 2.54)) (i32.const 0x00C8) (i32.const 2) (local.get $val) (i32.const 0x00BC) (i32.const 2) (i32.const 100))
        (call $emit_item (f64.mul (local.get $val) (f64.const 0.01)) (i32.const 0x00B8) (i32.const 1) (local.get $val) (i32.const 0x00BC) (i32.const 2) (i32.const 95))
        (call $emit_item (f64.mul (local.get $val) (f64.const 10.0)) (i32.const 0x00C0) (i32.const 2) (local.get $val) (i32.const 0x00BC) (i32.const 2) (i32.const 90))
      )
    )
    ;; mm (0x6d6d)
    (if (i32.eq (local.get $ucode) (i32.const 0x6d6d))
      (then
        (call $emit_item (f64.mul (local.get $val) (f64.const 0.1)) (i32.const 0x00BC) (i32.const 2) (local.get $val) (i32.const 0x00C0) (i32.const 2) (i32.const 100))
        (call $emit_item (f64.div (local.get $val) (f64.const 25.4)) (i32.const 0x00C8) (i32.const 2) (local.get $val) (i32.const 0x00C0) (i32.const 2) (i32.const 95))
        (call $emit_item (f64.mul (local.get $val) (f64.const 0.001)) (i32.const 0x00B8) (i32.const 1) (local.get $val) (i32.const 0x00C0) (i32.const 2) (i32.const 90))
      )
    )
    ;; ft (0x6674)
    (if (i32.eq (local.get $ucode) (i32.const 0x6674))
      (then
        (call $emit_item (f64.mul (local.get $val) (f64.const 0.3048)) (i32.const 0x00B8) (i32.const 1) (local.get $val) (i32.const 0x00C4) (i32.const 2) (i32.const 100))
        (call $emit_item (f64.mul (local.get $val) (f64.const 12.0)) (i32.const 0x00C8) (i32.const 2) (local.get $val) (i32.const 0x00C4) (i32.const 2) (i32.const 95))
        (call $emit_item (f64.mul (local.get $val) (f64.const 30.48)) (i32.const 0x00BC) (i32.const 2) (local.get $val) (i32.const 0x00C4) (i32.const 2) (i32.const 90))
      )
    )
    ;; in (0x696e)
    (if (i32.eq (local.get $ucode) (i32.const 0x696e))
      (then
        (call $emit_item (f64.mul (local.get $val) (f64.const 2.54)) (i32.const 0x00BC) (i32.const 2) (local.get $val) (i32.const 0x00C8) (i32.const 2) (i32.const 100))
        (call $emit_item (f64.mul (local.get $val) (f64.const 25.4)) (i32.const 0x00C0) (i32.const 2) (local.get $val) (i32.const 0x00C8) (i32.const 2) (i32.const 95))
        (call $emit_item (f64.div (local.get $val) (f64.const 12.0)) (i32.const 0x00C4) (i32.const 2) (local.get $val) (i32.const 0x00C8) (i32.const 2) (i32.const 90))
      )
    )

    ;; --- Temperature ---
    ;; c (0x63)
    (if (i32.eq (local.get $ucode) (i32.const 0x63))
      (then
        (call $emit_item (f64.add (f64.mul (local.get $val) (f64.const 1.8)) (f64.const 32.0)) (i32.const 0x00D0) (i32.const 1) (local.get $val) (i32.const 0x00CC) (i32.const 1) (i32.const 100))
        (call $emit_item (f64.add (local.get $val) (f64.const 273.15)) (i32.const 0x00D4) (i32.const 1) (local.get $val) (i32.const 0x00CC) (i32.const 1) (i32.const 95))
      )
    )
    ;; f (0x66)
    (if (i32.eq (local.get $ucode) (i32.const 0x66))
      (then
        (call $emit_item (f64.div (f64.sub (local.get $val) (f64.const 32.0)) (f64.const 1.8)) (i32.const 0x00CC) (i32.const 1) (local.get $val) (i32.const 0x00D0) (i32.const 1) (i32.const 100))
        (call $emit_item (f64.add (f64.div (f64.sub (local.get $val) (f64.const 32.0)) (f64.const 1.8)) (f64.const 273.15)) (i32.const 0x00D4) (i32.const 1) (local.get $val) (i32.const 0x00D0) (i32.const 1) (i32.const 95))
      )
    )
    ;; k (0x6b)
    (if (i32.eq (local.get $ucode) (i32.const 0x6b))
      (then
        (call $emit_item (f64.sub (local.get $val) (f64.const 273.15)) (i32.const 0x00CC) (i32.const 1) (local.get $val) (i32.const 0x00D4) (i32.const 1) (i32.const 100))
        (call $emit_item (f64.add (f64.mul (f64.sub (local.get $val) (f64.const 273.15)) (f64.const 1.8)) (f64.const 32.0)) (i32.const 0x00D0) (i32.const 1) (local.get $val) (i32.const 0x00D4) (i32.const 1) (i32.const 95))
      )
    )

    ;; --- Mass ---
    ;; kg (0x6b67)
    (if (i32.eq (local.get $ucode) (i32.const 0x6b67))
      (then
        (call $emit_item (f64.mul (local.get $val) (f64.const 2.20462262185)) (i32.const 0x00DC) (i32.const 2) (local.get $val) (i32.const 0x00D8) (i32.const 2) (i32.const 100))
        (call $emit_item (f64.mul (local.get $val) (f64.const 1000.0)) (i32.const 0x00E0) (i32.const 1) (local.get $val) (i32.const 0x00D8) (i32.const 2) (i32.const 95))
        (call $emit_item (f64.mul (local.get $val) (f64.const 35.2739619496)) (i32.const 0x00E4) (i32.const 2) (local.get $val) (i32.const 0x00D8) (i32.const 2) (i32.const 90))
      )
    )
    ;; lb (0x6c62) or lbs (0x6c6273)
    (if (i32.or (i32.eq (local.get $ucode) (i32.const 0x6c62)) (i32.eq (local.get $ucode) (i32.const 0x6c6273)))
      (then
        (call $emit_item (f64.mul (local.get $val) (f64.const 0.45359237)) (i32.const 0x00D8) (i32.const 2) (local.get $val) (i32.const 0x00DC) (i32.const 2) (i32.const 100))
        (call $emit_item (f64.mul (local.get $val) (f64.const 16.0)) (i32.const 0x00E4) (i32.const 2) (local.get $val) (i32.const 0x00DC) (i32.const 2) (i32.const 95))
        (call $emit_item (f64.mul (local.get $val) (f64.const 453.59237)) (i32.const 0x00E0) (i32.const 1) (local.get $val) (i32.const 0x00DC) (i32.const 2) (i32.const 90))
      )
    )
    ;; g (0x67)
    (if (i32.eq (local.get $ucode) (i32.const 0x67))
      (then
        (call $emit_item (f64.mul (local.get $val) (f64.const 0.03527396195)) (i32.const 0x00E4) (i32.const 2) (local.get $val) (i32.const 0x00E0) (i32.const 1) (i32.const 100))
        (call $emit_item (f64.mul (local.get $val) (f64.const 0.001)) (i32.const 0x00D8) (i32.const 2) (local.get $val) (i32.const 0x00E0) (i32.const 1) (i32.const 95))
        (call $emit_item (f64.mul (local.get $val) (f64.const 0.00220462262)) (i32.const 0x00DC) (i32.const 2) (local.get $val) (i32.const 0x00E0) (i32.const 1) (i32.const 90))
      )
    )
    ;; oz (0x6f7a)
    (if (i32.eq (local.get $ucode) (i32.const 0x6f7a))
      (then
        (call $emit_item (f64.mul (local.get $val) (f64.const 28.349523125)) (i32.const 0x00E0) (i32.const 1) (local.get $val) (i32.const 0x00E4) (i32.const 2) (i32.const 100))
        (call $emit_item (f64.mul (local.get $val) (f64.const 0.0625)) (i32.const 0x00DC) (i32.const 2) (local.get $val) (i32.const 0x00E4) (i32.const 2) (i32.const 95))
        (call $emit_item (f64.mul (local.get $val) (f64.const 0.028349523125)) (i32.const 0x00D8) (i32.const 2) (local.get $val) (i32.const 0x00E4) (i32.const 2) (i32.const 90))
      )
    )

    ;; --- Data Storage (IEC 1024-step) ---
    ;; b (0x62)
    (if (i32.eq (local.get $ucode) (i32.const 0x62))
      (then
        (call $emit_item (f64.div (local.get $val) (f64.const 1024.0)) (i32.const 0x00EC) (i32.const 2) (local.get $val) (i32.const 0x00E8) (i32.const 1) (i32.const 100))
        (call $emit_item (f64.div (local.get $val) (f64.const 1048576.0)) (i32.const 0x00F0) (i32.const 2) (local.get $val) (i32.const 0x00E8) (i32.const 1) (i32.const 95))
      )
    )
    ;; kb (0x6b62) or kib (0x6b6962)
    (if (i32.or (i32.eq (local.get $ucode) (i32.const 0x6b62)) (i32.eq (local.get $ucode) (i32.const 0x6b6962)))
      (then
        (call $emit_item (f64.mul (local.get $val) (f64.const 1024.0)) (i32.const 0x00E8) (i32.const 1) (local.get $val) (i32.const 0x00EC) (i32.const 2) (i32.const 100))
        (call $emit_item (f64.div (local.get $val) (f64.const 1024.0)) (i32.const 0x00F0) (i32.const 2) (local.get $val) (i32.const 0x00EC) (i32.const 2) (i32.const 95))
        (call $emit_item (f64.div (local.get $val) (f64.const 1048576.0)) (i32.const 0x00F4) (i32.const 2) (local.get $val) (i32.const 0x00EC) (i32.const 2) (i32.const 90))
      )
    )
    ;; mb (0x6d62) or mib (0x6d6962)
    (if (i32.or (i32.eq (local.get $ucode) (i32.const 0x6d62)) (i32.eq (local.get $ucode) (i32.const 0x6d6962)))
      (then
        (call $emit_item (f64.div (local.get $val) (f64.const 1024.0)) (i32.const 0x00F4) (i32.const 2) (local.get $val) (i32.const 0x00F0) (i32.const 2) (i32.const 100))
        (call $emit_item (f64.mul (local.get $val) (f64.const 1024.0)) (i32.const 0x00EC) (i32.const 2) (local.get $val) (i32.const 0x00F0) (i32.const 2) (i32.const 95))
        (call $emit_item (f64.mul (local.get $val) (f64.const 1048576.0)) (i32.const 0x00E8) (i32.const 1) (local.get $val) (i32.const 0x00F0) (i32.const 2) (i32.const 90))
      )
    )
    ;; gb (0x6762) or gib (0x676962)
    (if (i32.or (i32.eq (local.get $ucode) (i32.const 0x6762)) (i32.eq (local.get $ucode) (i32.const 0x676962)))
      (then
        (call $emit_item (f64.mul (local.get $val) (f64.const 1024.0)) (i32.const 0x00F0) (i32.const 2) (local.get $val) (i32.const 0x00F4) (i32.const 2) (i32.const 100))
        (call $emit_item (f64.div (local.get $val) (f64.const 1024.0)) (i32.const 0x00F8) (i32.const 2) (local.get $val) (i32.const 0x00F4) (i32.const 2) (i32.const 95))
        (call $emit_item (f64.mul (local.get $val) (f64.const 1048576.0)) (i32.const 0x00EC) (i32.const 2) (local.get $val) (i32.const 0x00F4) (i32.const 2) (i32.const 90))
      )
    )
    ;; tb (0x7462) or tib (0x746962)
    (if (i32.or (i32.eq (local.get $ucode) (i32.const 0x7462)) (i32.eq (local.get $ucode) (i32.const 0x746962)))
      (then
        (call $emit_item (f64.mul (local.get $val) (f64.const 1024.0)) (i32.const 0x00F4) (i32.const 2) (local.get $val) (i32.const 0x00F8) (i32.const 2) (i32.const 100))
        (call $emit_item (f64.mul (local.get $val) (f64.const 1048576.0)) (i32.const 0x00F0) (i32.const 2) (local.get $val) (i32.const 0x00F8) (i32.const 2) (i32.const 95))
      )
    )

    ;; Fallback to help menu if unit was unrecognized
    (if (i32.eqz (global.get $item_count))
      (then (return (call $pack (i32.const 0x0200) (i32.const 750))))
    )

    ;; Close JSON array and return packed (0x4000, len)
    (call $write_byte (i32.const 93)) ;; ']'
    (local.set $out_len (i32.sub (global.get $out_pos) (i32.const 0x4000)))
    (call $pack (i32.const 0x4000) (local.get $out_len))
  )

  ;; Execute ExecutionRequest JSON and return packed ExecutionEvent[] JSON
  (func (export "execute") (param $ptr i32) (param $len i32) (result i64)
    (call $pack (i32.const 0x0600) (i32.const 124))
  )
)
