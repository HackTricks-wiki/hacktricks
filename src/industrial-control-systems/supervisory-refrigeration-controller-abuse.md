# Supervisory Refrigeration Controller Abuse

{{#include ../banners/hacktricks-training.md}}

For OT process-safety prerequisites before active assessment, see [OT/ICS Assessment and Safety](README.md#assessment-priorities).

A refrigeration system manager coordinates compressor and case controllers but does not cool cases itself. Access to its management interface can therefore become control over many subordinate devices through normal configuration distribution. This is distinct from changing one thermostat or directly driving a compressor.<sup>[[2]](#references)[[3]](#references)</sup>

## Date-derived maintenance-code login

On affected Danfoss system managers, an alternate XML login accepts a code derived from the controller's date instead of an account password.<sup>[[1]](#references)[[2]](#references)</sup> On the SM800 and SC255, Synacktiv traced the `eds_only` and `quantum_only` attributes through `xml_load_file` and `check_authorize` to `check_code_of_day`. Its advisory also shows that `read_date_time` on `xml.cgi` discloses the controller's date without authentication.<sup>[[1]](#references)</sup> Claroty found a corresponding `getauth` path on the AK-SM 800A, but redacted its trigger attributes; the older models' attribute names should not be assumed to work on that platform.<sup>[[2]](#references)</sup>

Synacktiv documents the unauthenticated date query as follows:<sup>[[1]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

The code has no device-specific secret: recovering the algorithm from [firmware](../hardware-physical-access/firmware-analysis/) can yield a date-valid credential for devices with the same affected implementation.<sup>[[1]](#references)[[2]](#references)</sup> Confirm the model and firmware first. A date response alone does not establish that the alternate login is present or that a session was obtained.

## Bulk configuration and defrost-heater abuse

After administrative access, identify the system manager's mapped case controllers and whether its configuration-distribution function can update them together. A case setpoint change normally warms a cabinet only toward room temperature. To heat it beyond ambient, the relevant control is the case controller's electric evaporator defrost heater: defrost stops cooling and runs that heater until a sensor or timer terminates the cycle. Changing the defrost method, schedule, termination temperature, and time limit can keep the heater active instead. The manager can distribute those changes across many cases and suppress associated alarms, turning one supervisory compromise into a store-wide process change.<sup>[[3]](#references)</sup>

This is a physical-process hazard, not a safe live-system proof of concept. Where present, thermal cut-outs may limit heater operation, but continuous duty can still overheat a pre-existing weak electrical connection. Validate configuration and impact only in an approved lab or with the operator's process-safety plan.<sup>[[3]](#references)</sup>

## References

- [1] [Synacktiv - Authentication bypass in Danfoss System-Managers SM800 and SC255](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [2] [Claroty Team82 - Freeze the Controller, Defrost the Food](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [3] [Pen Test Partners - You don't need a nation state to warm up a fridge](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
