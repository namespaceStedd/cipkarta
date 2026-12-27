package namespace.stedd.mifare.type;

import static namespace.stedd.mifare.type.ValueTypeParameter.PlusAvailability.*;
import static namespace.stedd.mifare.type.ValueTypeParameter.Section.*;

/**
 * Перечисление формирования параметра типа значения (п.3.8.1).
 * @author Namespace Stedd
 */
public enum ValueTypeParameter {

    /*
     * Назначение блока данных Значение параметра
     * Блоки и данные
     * MIFARE Data/Value Blocks
     * MIFARE Sector Trailers
     * 0x00
     * Специализированные блоки
     * MFP Configuration Block 0xB0
     * Installation Identifier 0xB1
     * ATS Information 0xB2
     * Field Configuration Block 0xB3
     * Ключи секторов
     * AES Sector Keys (Key A) 0x4A
     * AES Sector Keys (Key B) 0x4B
     * Специализированные ключи
     * Originality Key 0x80
     * Card Master Key 0x90
     * Card Configuration Key 0x91
     * Level 2 Switch Key 0x92
     * Level 3 Switch Key 0x93
     * SL1 Card Authentication Key 0x94
     * Ключи виртуальных карт
     * Select VC Key 0xA0
     * Proximity Check Key 0xA1
     * VC Polling ENC Key 0xA2
     * VC Polling MAC Key 0xA3
     */

    /**
     * Блоки и данные (блоки данных, числовые блоки, завершающие блоки секторов).
     */
    DataValueBlocksAndSectorTrailers((byte) 0x00, BlocksAndData, MultiPass, (byte) 0xff, (byte) 0xff),

    /**
     * Глобальные настройки безопасности для всего чипа.
     */
    MFPConfigurationBlock((byte) 0xb0, SpecializedBlocks, MultiPass, (byte) 0x00, (byte) 0x00),

    /**
     * Идентификатор настройки при персонализации карты.
     */
    InstallationIdentifier((byte) 0xb1, SpecializedBlocks, MultiPass, (byte) 0x00, (byte) 0x00),

    /**
     * Первый ответный кадр (Answer To Select).
     */
    ATSInformation((byte) 0xb2, SpecializedBlocks, MultiPass, (byte) 0x00, (byte) 0x00),

    /**
     * Конфигурационный блок параметров полей.
     */
    FieldConfigurationBlock((byte) 0xb3, SpecializedBlocks, MultiPass, (byte) 0x00, (byte) 0x00),

    /**
     * Блок защиты от разрыва.
     */
    AntiTearingConfigurationBlock((byte) 0xb4, SpecializedBlocks, Ev1Only, (byte) 0x00, (byte) 0x00),

    /**
     * AES-ключ A, ключ чтения/аутентификации.
     * Им обычно аутентифицируются перед чтением защищённого блока
     */
    AESSectorKeyA((byte) 0x4a, SectorKeys, MultiPass, (byte) 0xff, (byte) 0x00),

    /**
     * AES-ключ B, ключ записи/смены конфигурации.
     * Им пишут данные и меняют access bits.
     */
    AESSectorKeyB((byte) 0x4b, SectorKeys, MultiPass, (byte) 0xff, (byte) 0x00),

    /**
     * Мастер‑ключ, гарантирующий уникальность ключей на каждой карте.
     */
    OriginalityKey((byte) 0x80, SpecializedKeys, PlusOnly, (byte) 0x00, (byte) 0x00),

    /**
     * Главный секретный ключ, из которого выводят все остальные ключи карты.
     */
    CardMasterKey((byte) 0x90, SpecializedKeys, MultiPass, (byte) 0x00, (byte) 0x00),

    /**
     * Ключ для смены Field Configuration Block.
     */
    CardConfigurationKey((byte) 0x91, SpecializedKeys, MultiPass, (byte) 0x00, (byte) 0x00),

    /**
     * Ключ переключения карты с SL1 на SL2.
     */
    Level2SwitchKey((byte) 0x92, SpecializedKeys, PlusOnly, (byte) 0x00, (byte) 0x00),

    /**
     * Ключ переключения карты с SL2 на SL3.
     */
    Level3SwitchKey((byte) 0x93, SpecializedKeys, MultiPass, (byte) 0x00, (byte) 0x00),

    /**
     * Ключ дополнительной AES-аутентификация в SL1.
     */
    SL1CardAuthenticationKey((byte) 0x94, SpecializedKeys, MultiPass, (byte) 0x00, (byte) 0x00),

    /**
     * Ключ переключения конкретного сектора на SL3.
     */
    L3SectorSwitchKey((byte) 0x96, SpecializedKeys, Ev1Only, (byte) 0x00, (byte) 0x00),

    /**
     * Ключ переключения конкретного сектора на смешанный режим работы SL1 и SL3.
     */
    L1L3MixSectorSwitchKey((byte) 0x97, SpecializedKeys, Ev1Only, (byte) 0x00, (byte) 0x00),

    /**
     * AES-ключ для выбора и управления виртуального представления карты,
     * используемого для защиты от relay‑атак и
     * для более гибкой работы с несколькими логическими картами на одном чипе.
     */
    SelectVCKey((byte) 0xa0, VirtualCardKeys, PlusOnly, (byte) 0x00, (byte) 0x00),

    /**
     * AES‑ключ для защиты от relay‑атак
     * за счёт проверки реального присутствия карты в ближнем поле считывателя.
     */
    ProximityCheckKey((byte) 0xa1, VirtualCardKeys, MultiPass, (byte) 0x00, (byte) 0x00),

    /**
     * AES-ключ для шифрования данных при опросе виртуальных карт.
     */
    VCPollingOrSelectENCKey((byte) 0xa2, VirtualCardKeys, MultiPass, (byte) 0x00, (byte) 0x00),

    /**
     * AES‑ключ для расчёта и проверки MAC‑подписи.
     */
    VCPollingOrSelectMACKey((byte) 0xa3, VirtualCardKeys, MultiPass, (byte) 0x00, (byte) 0x00),

    /**
     * Секретный ключ, использующийся функцией Transaction MAC
     * для обеспечения безопасности и проверки подлинности транзакций.
     */
    TransactionMACKey1((byte) 0xc1, TransactionBlocks, Ev1Only, (byte) 0x00, (byte) 0x00),

    /**
     * Ключ для Transaction MAC, задающий параметры формирования кода аутентификации транзакции.
     */
    TransactionMACConfKey1((byte) 0xc1, TransactionBlocks, Ev1Only, (byte) 0x01, (byte) 0x00),

    /**
     * Блок конфигурации/данных, определяющий, как и для каких операций применяется Transaction MAC.
     */
    TransactionMACBlock1((byte) 0xc1, TransactionBlocks, Ev1Only, (byte) 0x02, (byte) 0x00),

    /**
     * Блок подтверждения идентификатора считывателя.
     */
    CommitReaderIDBlock1((byte) 0xc1, TransactionBlocks, Ev1Only, (byte) 0x03, (byte) 0x00),

    /**
     * Блок, описывающий правила применения Transaction MAC для конкретного TMAC-ключа.
     */
    TMConfigurationBlock10((byte) 0xc1, TransactionBlocks, Ev1Only, (byte) 0x04, (byte) 0x00),

    /**
     * Блок, описывающий правила применения Transaction MAC для конкретного TMAC-ключа.
     */
    TMConfigurationBlock11((byte) 0xc1, TransactionBlocks, Ev1Only, (byte) 0x05, (byte) 0x00),

    /**
     * Блок, описывающий правила применения Transaction MAC для конкретного TMAC-ключа.
     */
    TMConfigurationBlock12((byte) 0xc1, TransactionBlocks, Ev1Only, (byte) 0x06, (byte) 0x00),

    /**
     * Секретный ключ, использующийся функцией Transaction MAC
     * для обеспечения безопасности и проверки подлинности транзакций.
     */
    TransactionMACKey2((byte) 0xc2, TransactionBlocks, Ev1Only, (byte) 0x00, (byte) 0x00),

    /**
     * Ключ для Transaction MAC, задающий параметры формирования кода аутентификации транзакции.
     */
    TransactionMACConfKey2((byte) 0xc2, TransactionBlocks, Ev1Only, (byte) 0x01, (byte) 0x00),

    /**
     * Блок конфигурации/данных, определяющий, как и для каких операций применяется Transaction MAC.
     */
    TransactionMACBlock2((byte) 0xc2, TransactionBlocks, Ev1Only, (byte) 0x02, (byte) 0x00),

    /**
     * Блок подтверждения идентификатора считывателя.
     */
    CommitReaderIDBlock2((byte) 0xc2, TransactionBlocks, Ev1Only, (byte) 0x03, (byte) 0x00),

    /**
     * Блок, описывающий правила применения Transaction MAC для конкретного TMAC-ключа.
     */
    TMConfigurationBlock20((byte) 0xc2, TransactionBlocks, Ev1Only, (byte) 0x04, (byte) 0x00),

    /**
     * Блок, описывающий правила применения Transaction MAC для конкретного TMAC-ключа.
     */
    TMConfigurationBlock21((byte) 0xc2, TransactionBlocks, Ev1Only, (byte) 0x05, (byte) 0x00),

    /**
     * Блок, описывающий правила применения Transaction MAC для конкретного TMAC-ключа.
     */
    TMConfigurationBlock22((byte) 0xc2, TransactionBlocks, Ev1Only, (byte) 0x06, (byte) 0x00),

    /**
     * Секретный ключ, использующийся функцией Transaction MAC
     * для обеспечения безопасности и проверки подлинности транзакций.
     */
    TransactionMACKey3((byte) 0xc3, TransactionBlocks, Ev1Only, (byte) 0x00, (byte) 0x00),

    /**
     * Ключ для Transaction MAC, задающий параметры формирования кода аутентификации транзакции.
     */
    TransactionMACConfKey3((byte) 0xc3, TransactionBlocks, Ev1Only, (byte) 0x01, (byte) 0x00),

    /**
     * Блок конфигурации/данных, определяющий, как и для каких операций применяется Transaction MAC.
     */
    TransactionMACBlock3((byte) 0xc3, TransactionBlocks, Ev1Only, (byte) 0x02, (byte) 0x00),

    /**
     * Блок подтверждения идентификатора считывателя.
     */
    CommitReaderIDBlock3((byte) 0xc3, TransactionBlocks, Ev1Only, (byte) 0x03, (byte) 0x00),

    /**
     * Блок, описывающий правила применения Transaction MAC для конкретного TMAC-ключа.
     */
    TMConfigurationBlock30((byte) 0xc3, TransactionBlocks, Ev1Only, (byte) 0x04, (byte) 0x00),

    /**
     * Блок, описывающий правила применения Transaction MAC для конкретного TMAC-ключа.
     */
    TMConfigurationBlock31((byte) 0xc3, TransactionBlocks, Ev1Only, (byte) 0x05, (byte) 0x00),

    /**
     * Блок, описывающий правила применения Transaction MAC для конкретного TMAC-ключа.
     */
    TMConfigurationBlock32((byte) 0xc3, TransactionBlocks, Ev1Only, (byte) 0x06, (byte) 0x00),

    /**
     * Секретный ключ, использующийся функцией Transaction MAC
     * для обеспечения безопасности и проверки подлинности транзакций.
     */
    TransactionMACKey4((byte) 0xc4, TransactionBlocks, Ev1Only, (byte) 0x00, (byte) 0x00),

    /**
     * Ключ для Transaction MAC, задающий параметры формирования кода аутентификации транзакции.
     */
    TransactionMACConfKey4((byte) 0xc4, TransactionBlocks, Ev1Only, (byte) 0x01, (byte) 0x00),

    /**
     * Блок конфигурации/данных, определяющий, как и для каких операций применяется Transaction MAC.
     */
    TransactionMACBlock4((byte) 0xc4, TransactionBlocks, Ev1Only, (byte) 0x02, (byte) 0x00),

    /**
     * Блок подтверждения идентификатора считывателя.
     */
    CommitReaderIDBlock4((byte) 0xc4, TransactionBlocks, Ev1Only, (byte) 0x03, (byte) 0x00),

    /**
     * Блок, описывающий правила применения Transaction MAC для конкретного TMAC-ключа.
     */
    TMConfigurationBlock40((byte) 0xc4, TransactionBlocks, Ev1Only, (byte) 0x04, (byte) 0x00),

    /**
     * Блок, описывающий правила применения Transaction MAC для конкретного TMAC-ключа.
     */
    TMConfigurationBlock41((byte) 0xc4, TransactionBlocks, Ev1Only, (byte) 0x05, (byte) 0x00),

    /**
     * Блок, описывающий правила применения Transaction MAC для конкретного TMAC-ключа.
     */
    TMConfigurationBlock42((byte) 0xc4, TransactionBlocks, Ev1Only, (byte) 0x06, (byte) 0x00),

    ;

    /**
     * Значение параметра.
     */
    private final byte parameterValue;

    /**
     * Раздел назначения блока данных.
     */
    private final Section section;

    /**
     * Доступность параметра в картах Mifare Plus разных версий.
     */
    private final PlusAvailability availability;

    /**
     * Номер сектора по умолчанию.
     */
    private final byte defaultSector;

    /**
     * Номер блока по умолчанию.
     */
    private final byte defaultBlock;

    /**
     * Создание назначения блока данных.
     * @author Namespace Stedd
     * @param parameterValue значение параметра
     * @param section раздел назначения блока данных
     * @param availability доступность параметра в картах Mifare Plus разных версий
     * @param defaultSector номер сектора по умолчанию
     * @param defaultBlock номер блока по умолчанию
     */
    ValueTypeParameter(byte parameterValue, Section section, PlusAvailability availability, byte defaultSector, byte defaultBlock) {
        this.parameterValue = parameterValue;
        this.section = section;
        this.availability = availability;
        this.defaultSector = defaultSector;
        this.defaultBlock = defaultBlock;
    }

    /**
     * Получение значения параметра.
     * @author Namespace Stedd
     * @return значение параметра
     */
    public byte getParameterValue() {
        return this.parameterValue;
    }

    /**
     * Получение раздела назначения блока данных.
     * @author Namespace Stedd
     * @return раздел назначения блока данных
     */
    public Section getSection() {
        return this.section;
    }

    /**
     * Получение доступности параметра в картах Mifare Plus разных версий.
     * @author Namespace Stedd
     * @return доступность параметра в картах Mifare Plus разных версий
     */
    public PlusAvailability getAvailability() {
        return this.availability;
    }

    /**
     * Получение номера сектора по умолчанию.
     * @author Namespace Stedd
     * @return номер сектора по умолчанию
     */
    public byte getDefaultSector() {
        return this.defaultSector;
    }

    /**
     * Получение номера блока по умолчанию.
     * @author Namespace Stedd
     * @return номер блока по умолчанию
     */
    public byte getDefaultBlock() {
        return this.defaultBlock;
    }

    /**
     * Получение связки номер сектора/номер блока по умолчанию.
     * @author Namespace Stedd
     * @return идентификатор блока
     */
    public byte[] getAbsoluteBlock() {
        return new byte[] { this.defaultSector, this.defaultBlock };
    }

    /**
     * Проверка включения номера сектора.
     * @author Namespace Stedd
     * @param sectorNumber номер сектора
     * @return идентификация конкретного блока
     */
    public byte[] check(byte sectorNumber) {
        return this.check(sectorNumber, (byte) 0x00);
    }

    /**
     * Проверка включения номеров сектора и блока.
     * @author Namespace Stedd
     * @param sectorNumber номер сектора
     * @param blockNumber номер блока в секторе
     * @return идентификация конкретного блока
     */
    public byte[] check(byte sectorNumber, byte blockNumber) {
        return switch (this) {
            case DataValueBlocksAndSectorTrailers -> new byte[] { sectorNumber, blockNumber };
            case AESSectorKeyA, AESSectorKeyB -> new byte[] { sectorNumber, this.defaultBlock };
            default -> this.getAbsoluteBlock();
//            default -> new byte[] { this.defaultSector, this.defaultBlock };
//            case AESSectorKeyA, AESSectorKeyB -> new byte[] { sectorNumber, 0x00 };
//            case TransactionMACKey1, TransactionMACKey2, TransactionMACKey3, TransactionMACKey4 -> new byte[] { 0x00, 0x00 };
        };
    }

    /**
     * Перечисление разделов назначения блока данных.
     * @author Namespace Stedd
     */
    public enum Section {

        /**
         * Блоки и данные.
         */
        BlocksAndData,

        /**
         * Специализированные блоки.
         */
        SpecializedBlocks,

        /**
         * Ключи секторов.
         */
        SectorKeys,

        /**
         * Специализированные ключи.
         */
        SpecializedKeys,

        /**
         * Ключи виртуальных карт.
         */
        VirtualCardKeys,

        /**
         * Блоки Transaction MAC.
         */
        TransactionBlocks,

        ;

    }

    /**
     * Перечисление доступности параметров в картах Mifare Plus разных версий.
     */
    public enum PlusAvailability {

        /**
         * Параметр доступен только в базовой версии Plus-карт.
         */
        PlusOnly,

        /**
         * Параметр доступен только в Plus EV1.
         */
        Ev1Only,

        /**
         * Параметр доступен в обеих версиях карт.
         */
        MultiPass,

        ;

    }

}
