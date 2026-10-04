<!--
Template for a case overview (README.md). It follows the README Standard in docs/SCHEMA.md (rules RS-1 to RS-6):
title format, required section order, question labels, a Status-only Case Status, root index agreement, and the
canonical Investigation Scope stated once per case (normally in the case's Evidence Inventory document).
Replace every <placeholder>. Omit a conditional section rather than fill it with placeholder text.
-->
# Investigation Report – Case NNN: <Case Title>

**Document Type:** Case Overview  
**Case Title:** <Case Title>  
**Case ID:** <NNN-case-slug>  
**Documentation Started:** <YYYY-MM-DD>  
**Documentation Last Updated:** <YYYY-MM-DD>  
**Author:** <Author>  
**Time Standard:** UTC  
**Source Platform:** <CyberDefenders CyberRange | Security Blue Team CyberRange>  

## Case Contents

Link every document in the case, grouped by directory (docs/SCHEMA.md, section 9).

## 1. Overview

### Objective

What the investigation set out to establish.

### Scenario Summary

The scenario as supplied, marked as range-supplied where it is not observed.

## 2. Environment & Tools Used

### Environment Description

Systems, images or log sources examined.

### Tools Used

Tools used in the analysis.

## 3. Evidence Collected

The artifacts analysed and their provenance (range-supplied, generated during analysis).

## 4. Analysis & Findings

One subsection per finding, in question order where the case has a structured question set. Label a heading
with the questions whose recorded answers it states: (Q1), (Q1, Q2), (Q5–Q7). State each answer with its
provenance label: Observed, Range-confirmed, External enrichment or Analyst inference (docs/SCHEMA.md, section 6).
Where a recorded answer is a credential, write `<REDACTED>` beside its non-secret identifier (for example the
cookie or account name) and label the heading only where that anchor is present; a question with no answer
recorded in text carries no label (docs/SCHEMA.md, RS-3).

### 4.1 <Finding> (Q1)

<Recorded answer and its basis.>

### 4.2 <Finding> (Q2, Q3)

<Recorded answers and their basis.>

## 5. <Conditional section>

Conditional sections, where the case has content for them: Timeline (UTC); Indicators of Compromise (Defanged);
MITRE ATT&CK Alignment; Limitations or Evidence Boundary; Reports.

## 6. Case Status

**Status:** Complete
