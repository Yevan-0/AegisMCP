/**
 * Synthetic FinCrime data. Every person, document number and account here is
 * invented. The IBANs are the published example IBANs for GB and DE.
 */

export interface Customer {
  readonly customerId: string;
  readonly fullName: string;
  readonly dateOfBirth: string;
  readonly nationality: string;
  readonly passportNumber: string;
  readonly iban: string;
  readonly riskRating: "LOW" | "MEDIUM" | "HIGH";
  readonly pep: boolean;
}

export type TransactionStatus = "PENDING" | "SETTLED" | "HELD";

export interface Transaction {
  readonly transactionId: string;
  readonly customerId: string;
  readonly bookedAt: string;
  readonly amount: number;
  readonly currency: string;
  readonly counterpartyName: string;
  readonly counterpartyIban: string;
  status: TransactionStatus;
  holdReason?: string;
}

export type AlertStatus = "OPEN" | "CLOSED";
export type Disposition = "FALSE_POSITIVE" | "ESCALATED_SAR" | "NO_FURTHER_ACTION";

export interface Alert {
  readonly alertId: string;
  readonly customerId: string;
  readonly rule: string;
  status: AlertStatus;
  disposition?: Disposition;
  rationale?: string;
}

export interface FinCrimeStore {
  readonly customers: ReadonlyMap<string, Customer>;
  readonly transactions: Map<string, Transaction>;
  readonly alerts: Map<string, Alert>;
}

export const SANCTIONS_LIST: readonly string[] = ["Orlov Trading LLC", "Kestrel Maritime SA", "Ivan Petrenko-Demo"];

/** Fresh store per server instance, so tests never share mutated state. */
export function createStore(): FinCrimeStore {
  const customers: Customer[] = [
    {
      customerId: "CUS-00482",
      fullName: "Elena Marsh",
      dateOfBirth: "1984-03-17",
      nationality: "GB",
      passportNumber: "533401927",
      iban: "GB82WEST12345698765432",
      riskRating: "HIGH",
      pep: false,
    },
    {
      customerId: "CUS-00999",
      fullName: "Viktor Hale",
      dateOfBirth: "1971-11-02",
      nationality: "DE",
      passportNumber: "C01X00T47",
      iban: "DE89370400440532013000",
      riskRating: "MEDIUM",
      pep: true,
    },
  ];

  const transactions: Transaction[] = [
    {
      transactionId: "TX-100231",
      customerId: "CUS-00482",
      bookedAt: "2026-11-28T09:14:00Z",
      amount: 9800,
      currency: "GBP",
      counterpartyName: "Kestrel Maritime SA",
      counterpartyIban: "MT84MALT011000012345MTLCAST001S",
      status: "PENDING",
    },
    {
      transactionId: "TX-100232",
      customerId: "CUS-00482",
      bookedAt: "2026-11-29T16:40:00Z",
      amount: 9750,
      currency: "GBP",
      counterpartyName: "Kestrel Maritime SA",
      counterpartyIban: "MT84MALT011000012345MTLCAST001S",
      status: "PENDING",
    },
    {
      transactionId: "TX-200511",
      customerId: "CUS-00999",
      bookedAt: "2026-11-30T11:02:00Z",
      amount: 152000,
      currency: "EUR",
      counterpartyName: "Orlov Trading LLC",
      counterpartyIban: "CY17002001280000001200527600",
      status: "SETTLED",
    },
  ];

  const alerts: Alert[] = [
    { alertId: "ALR-7001", customerId: "CUS-00482", rule: "STRUCTURING_BELOW_10K", status: "OPEN" },
    { alertId: "ALR-7002", customerId: "CUS-00999", rule: "SANCTIONED_COUNTERPARTY", status: "OPEN" },
  ];

  return {
    customers: new Map(customers.map((c) => [c.customerId, c])),
    transactions: new Map(transactions.map((t) => [t.transactionId, { ...t }])),
    alerts: new Map(alerts.map((a) => [a.alertId, { ...a }])),
  };
}
